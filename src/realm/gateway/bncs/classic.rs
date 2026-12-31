// SPDX-License-Identifier: AGPL-3.0-or-later

//! `0xE8`: a 1.14d client announces itself and binds its session key, before it signs in with a name and a password.

use std::io;

use d2_bnet::device_auth::{
    DeviceRefusal, DeviceReply, DeviceRequest, FORM_CLASS7, FORM_SEAT_TICKETS_V2,
};
use d2_tickets::{ProofBinding, verify_classic_bind};

use super::{ClassicPolicy, Phase, Session, Step, invalid_request};

/// An announced connection is a 1.14d connection until it closes.
pub(super) struct Announced {
    channels: u32,
    class7: bool,
    binding: Binding,
}

enum Binding {
    /// What the next `ClassicBind` has to sign.
    Nonce([u8; 32]),
    /// The session key.
    Bound([u8; 32]),
}

fn random_nonce() -> io::Result<[u8; 32]> {
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| io::Error::other("gateway randomness unavailable"))?;
    Ok(nonce)
}

fn refused(reason: DeviceRefusal, next_nonce: Option<[u8; 32]>) -> Step {
    eprintln!("classic seats: a 1.14d client was refused: {reason:?}");
    Step {
        replies: vec![DeviceReply::Refused { reason, next_nonce }.into()],
        close: next_nonce.is_none(),
    }
}

impl Session<'_> {
    pub(in crate::realm::gateway) fn with_classic(self, policy: Option<ClassicPolicy>) -> Self {
        Self {
            classic: policy,
            ..self
        }
    }

    /// The session key, mod channels and class 7 answer of a 1.14d connection; an unbound one may do nothing yet.
    pub(super) fn bound_key(&self) -> io::Result<Option<([u8; 32], u32, bool)>> {
        match &self.announced {
            None => Ok(None),
            Some(Announced {
                channels,
                class7,
                binding: Binding::Bound(key),
            }) => Ok(Some((*key, *channels, *class7))),
            Some(Announced {
                binding: Binding::Nonce(_),
                ..
            }) => Err(invalid_request()),
        }
    }

    pub(super) fn classic_request(
        &mut self,
        policy: ClassicPolicy,
        request: DeviceRequest,
    ) -> io::Result<Step> {
        if let Some(origin) = &self.origin
            && !origin.limits.classic_try(origin)
        {
            return Ok(self.end_classic(DeviceRefusal::RateLimited));
        }
        match request {
            DeviceRequest::Announce {
                forms,
                mod_channels,
            } => self.announce(policy, forms, mod_channels),
            DeviceRequest::ClassicBind { .. } => self.bind_classic(&request),
        }
    }

    fn end_classic(&mut self, reason: DeviceRefusal) -> Step {
        self.phase = Phase::Closed;
        refused(reason, None)
    }

    fn announce(
        &mut self,
        policy: ClassicPolicy,
        forms: u32,
        mod_channels: u32,
    ) -> io::Result<Step> {
        if !matches!(self.phase, Phase::Checked(_)) || self.announced.is_some() || self.login_tried
        {
            return Err(invalid_request());
        }
        // A bit that was not asked for would change the answer an older client reads.
        let class7 = policy.edition3 && forms & FORM_CLASS7 != 0;
        let mut forms = forms & FORM_SEAT_TICKETS_V2;
        // A signature needs the TLS exporter of a QUIC connection.
        let provable = self.origin.is_some()
            && self
                .identity
                .as_ref()
                .is_some_and(|gate| gate.exporter.is_some());
        if forms == 0 || !provable {
            return Ok(self.end_classic(DeviceRefusal::Disabled));
        }
        if class7 {
            forms |= FORM_CLASS7;
        }
        let nonce = random_nonce()?;
        let mod_channels = policy.channels & mod_channels;
        self.announced = Some(Announced {
            channels: mod_channels,
            class7,
            binding: Binding::Nonce(nonce),
        });
        // Its address has paid for this connection's logon.
        self.login_addr = Some(true);
        Ok(Step::replies(vec![
            DeviceReply::Announced {
                forms,
                mod_channels,
                nonce,
            }
            .into(),
        ]))
    }

    fn bind_classic(&mut self, request: &DeviceRequest) -> io::Result<Step> {
        let exporter = self.identity.as_ref().and_then(|gate| gate.exporter);
        let (Some(announced), Some(exporter)) = (&mut self.announced, exporter) else {
            return Err(invalid_request());
        };
        let Binding::Nonce(nonce) = announced.binding else {
            return Ok(self.end_classic(DeviceRefusal::NotAllowed));
        };
        let (Some((key, signature)), Ok(Some(part))) = (request.proof(), request.signed_part())
        else {
            return Err(invalid_request());
        };
        let good =
            verify_classic_bind(key, signature, &ProofBinding { exporter, nonce }, &part).is_ok();
        if !good {
            // Whatever came of it, a nonce is good for one try.
            let next = random_nonce()?;
            announced.binding = Binding::Nonce(next);
            return Ok(refused(DeviceRefusal::BadProof, Some(next)));
        }
        announced.binding = Binding::Bound(*key);
        Ok(Step::replies(vec![DeviceReply::Bound.into()]))
    }
}
