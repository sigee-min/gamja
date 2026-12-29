//! Keep a confirmed WRITE client alive while the state mutex is released for I/O.
use super::Shared;
use crate::{state::State, wire::StateId};

pub(super) struct Pin<'a> {
    shared: &'a Shared,
    client: Option<u64>,
}
impl<'a> Pin<'a> {
    pub fn begin(shared: &'a Shared, state: &mut State, id: StateId) -> Option<Self> {
        state.pin_write_client(id).map(|client| Self {
            shared,
            client: Some(client),
        })
    }
    pub fn finish(&mut self, state: &mut State) {
        if let Some(client) = self.client.take() {
            state.unpin_write_client(client, false);
        }
    }
}
impl Drop for Pin<'_> {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            let mut state = self.shared.state.lock();
            state.unpin_write_client(client, std::thread::panicking());
        }
    }
}
