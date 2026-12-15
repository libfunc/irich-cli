use std::{collections::VecDeque, path::Path};

use serde::{Deserialize, Serialize};

use super::{
    journal::{RecordedOutcome, SessionRecord},
    session::SessionEvent,
};
use crate::api::{Error, Result};

const MAX_BUFFERED_EVENTS: usize = 16;
const PAUSE_AT: usize = MAX_BUFFERED_EVENTS - 4;
const MAX_BATCH_BYTES: usize = 2 * 1024 * 1024 - 128;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Delivery {
    pub position: u64,
    pub event: SessionEvent,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct Deliveries {
    pending: VecDeque<Delivery>,
}

impl Deliveries {
    fn push(&mut self, position: u64, event: SessionEvent) -> Result<()> {
        let limit = if matches!(event, SessionEvent::Stopped) {
            MAX_BUFFERED_EVENTS
        } else {
            MAX_BUFFERED_EVENTS - 1
        };
        if self.pending.len() >= limit {
            return Err(Error::local("The local delivery queue is full."));
        }
        let entry = Delivery { position, event };
        if serde_json::to_vec(&entry)
            .map_err(|_| Error::protocol("Could not encode a local event."))?
            .len()
            + 1
            > MAX_BATCH_BYTES
        {
            return Err(Error::protocol("A local event exceeds its delivery limit."));
        }
        self.pending.push_back(entry);
        Ok(())
    }

    pub fn should_pause(&self) -> bool {
        self.pending.len() >= PAUSE_AT
    }

    pub fn has_room_before_stop_receipt(&self) -> bool {
        self.pending.len() < MAX_BUFFERED_EVENTS - 1
    }

    pub fn has_pause_notice(&self) -> bool {
        self.pending
            .iter()
            .any(|delivery| matches!(delivery.event, SessionEvent::DeliveryPaused))
    }

    pub fn has_unacknowledged_outcome_unknown(&self) -> bool {
        self.pending
            .iter()
            .any(|delivery| matches!(delivery.event, SessionEvent::OutcomeUnknown { .. }))
    }

    pub(crate) fn batch(&self) -> Result<Vec<Delivery>> {
        let mut bytes = 0;
        let mut batch = Vec::new();
        for delivery in &self.pending {
            let size = serde_json::to_vec(delivery)
                .map_err(|_| Error::protocol("Could not encode a local event."))?
                .len()
                + 1;
            if bytes + size > MAX_BATCH_BYTES {
                if batch.is_empty() {
                    return Err(Error::protocol("A local event exceeds its delivery limit."));
                }
                break;
            }
            bytes += size;
            batch.push(delivery.clone());
        }
        Ok(batch)
    }

    pub fn until(&self, position: u64) -> impl Iterator<Item = &SessionEvent> {
        self.pending
            .iter()
            .take_while(move |delivery| delivery.position <= position)
            .map(|delivery| &delivery.event)
    }

    fn discard_through(&mut self, position: u64) {
        while self
            .pending
            .front()
            .is_some_and(|delivery| delivery.position <= position)
        {
            self.pending.pop_front();
        }
    }

    pub fn outcome(&self, id: &str) -> Option<SessionEvent> {
        self.pending
            .iter()
            .rev()
            .find(|entry| match &entry.event {
                SessionEvent::Started { id: request, .. }
                | SessionEvent::Completed { id: request, .. }
                | SessionEvent::Busy { id: request }
                | SessionEvent::OutcomeUnknown { id: request } => request == id,
                _ => false,
            })
            .map(|delivery| delivery.event.clone())
    }
}

impl SessionRecord {
    pub fn offer_deliveries(&mut self, path: &Path) -> Result<Vec<Delivery>> {
        let batch = self.deliveries.batch()?;
        if let Some(last) = batch.last()
            && last.position > self.last_offered_position
        {
            self.last_offered_position = last.position;
            self.save(path)?;
        }
        Ok(batch)
    }

    pub fn enqueue(&mut self, path: &Path, event: SessionEvent) -> Result<()> {
        let position = self
            .last_emitted_position
            .max(self.last_confirmed_position)
            .checked_add(1)
            .ok_or_else(|| Error::local("The local delivery sequence is exhausted."))?;
        self.deliveries.push(position, event)?;
        self.last_emitted_position = position;
        // The decision, turn stage, position and its event are committed together.
        self.save(path)
    }

    pub fn acknowledge(&mut self, path: &Path, position: u64) -> Result<()> {
        if position <= self.last_confirmed_position {
            return Ok(());
        }
        if position > self.last_offered_position {
            return Err(Error::protocol(
                "The local delivery position was not offered.",
            ));
        }
        let mut next = self.clone();
        for event in self.deliveries.until(position) {
            let (id, outcome) = match event {
                SessionEvent::Completed { id, .. } => (id, RecordedOutcome::Completed),
                SessionEvent::Busy { id } => (id, RecordedOutcome::Busy),
                _ => continue,
            };
            next.command_outcomes.insert(id.clone(), outcome);
            if next
                .pending
                .as_ref()
                .is_some_and(|pending| &pending.id == id)
            {
                next.pending = None;
            }
        }
        next.last_confirmed_position = position;
        next.deliveries.discard_through(position);
        next.save(path)?;
        *self = next;
        Ok(())
    }
}
