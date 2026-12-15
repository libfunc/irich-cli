use std::{collections::VecDeque, path::Path};

use serde::{Deserialize, Serialize};

use super::{journal::SessionRecord, session::SessionEvent};
use crate::api::{Error, Result};

const MAX_BUFFERED_EVENTS: usize = 16;
const MAX_BATCH_BYTES: usize = 2 * 1024 * 1024 - 128;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Delivery {
    pub position: u64,
    pub event: SessionEvent,
}

#[derive(Default)]
pub(crate) struct Deliveries {
    pending: VecDeque<Delivery>,
}

impl Deliveries {
    pub fn push(
        &mut self,
        record: &mut SessionRecord,
        path: &Path,
        event: SessionEvent,
    ) -> Result<()> {
        if self.pending.len() >= MAX_BUFFERED_EVENTS {
            return Err(Error::local("The local delivery queue is full."));
        }
        let position = record
            .last_emitted_position
            .max(record.last_confirmed_position)
            .checked_add(1)
            .ok_or_else(|| Error::local("The local delivery sequence is exhausted."))?;
        record.last_emitted_position = position;
        // A successor may have lost an in-memory event. It must never reuse its position.
        record.save(path)?;
        self.pending.push_back(Delivery { position, event });
        Ok(())
    }

    pub fn batch(&self) -> Result<Vec<Delivery>> {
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

    pub fn discard_through(&mut self, position: u64) {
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
