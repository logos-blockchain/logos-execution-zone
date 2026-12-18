//! Event poster program.
//!
//! Posts an event based on the message.

use lee_core::program::{ProgramEvent, ReceiveInput, Response};

lee_core::actor_entrypoint!(handle_message);

fn handle_message(_input: &ReceiveInput, message: u8) -> Response {
    Response::keep_state().event(ProgramEvent {
        selector: [message; 8],
        data: vec![message],
    })
}
