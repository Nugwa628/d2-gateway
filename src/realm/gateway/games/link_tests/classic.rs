// SPDX-License-Identifier: AGPL-3.0-or-later

//! Games and joins of 1.14d players (PRINCIPAL.md sections 7 to 9): what the ticket allows, on which nodes they play, and
//! that nothing starts or is handed out after a sign-in has ended.

use d2_link::control::ClassicSeatOffer;
use d2_tickets::{
    AnyTicket, Principal as Holder, SEAT_CAP_CLASS7, SEAT_CAP_CLASSIC_114D,
    SEAT_CAP_EDITION3_WITHOUT_DLC, SEAT_CHANNELS_KNOWN, SEAT_TICKET_LEN, SeatProofKind,
    verify_any_ticket,
};

use super::*;
use crate::realm::{
    gateway::bncs::{ClassicPolicy, ClassicSession, SessionGate},
    link::{
        HubConfig,
        testkit::{Node, Player, owner, player, up_class7, up_classic},
    },
};

const PHONE: u8 = 0xD1;

/// Several nodes behind one lobby, and heroes for alice (who has a Battle.net identity) and frodo.
struct Realm {
    rig: Rig,
    games: Arc<Mutex<Games>>,
    sims: Vec<(String, Sim)>,
}

impl Realm {
    /// One operator node per flag, named n-0 and up; the flag says whether it announces 1.14d seats.
    fn new(rig: Rig, announcing: &[bool]) -> Self {
        let ups: Vec<Up> = announcing
            .iter()
            .map(|on| if *on { up_classic as Up } else { up })
            .collect();
        Self::with_nodes(rig, &ups)
    }

    fn with_nodes(rig: Rig, ups: &[Up]) -> Self {
        let key = rig.rotate_key();
        let mut sims = Vec::new();
        for (n, up) in (0u8..).zip(ups) {
            let id = format!("n-{n}");
            let (_, mut conn) = up(&rig, &id, i32::from(n) + 1, 0x11 + n, 1);
            conn.send(ControlFrame::KeysAck { active_key_id: key });
            sims.push((id, Sim::start(conn)));
        }
        seed_character(&rig, "alice", "Iris");
        let games = Arc::new(Mutex::new(linked_games(&rig)));
        Self { rig, games, sims }
    }

    fn one() -> Self {
        Self::new(Rig::classic(), &[true])
    }

    fn sim(&self, node: usize) -> &Sim {
        &self.sims[node].1
    }

    fn create(&self, who: &Principal, name: &str) -> u32 {
        self.create_hero(who, &hero_of(who), name)
    }

    fn create_hero(&self, who: &Principal, hero: &Selected, name: &str) -> u32 {
        Access::Shared(&self.games)
            .create_as(
                who,
                hero,
                &create_req(name, ""),
                None,
                true,
                true,
                &CreatePreference::default(),
            )
            .unwrap()
            .result
    }

    fn join(&self, who: &Principal, name: &str) -> Joined {
        join_in(&self.games, who, name)
    }

    fn created_on(&self) -> Vec<String> {
        let creates = |(id, sim): &(String, Sim)| vec![id.clone(); lock(&sim.seen).creates.len()];
        self.sims.iter().flat_map(creates).collect()
    }

    /// Every seat a node was offered: how many in today's form, and those in the 1.14d form.
    fn offers(&self) -> (usize, Vec<ClassicSeatOffer>) {
        let mut native = 0;
        let mut classic = Vec::new();
        for (_, sim) in &self.sims {
            let seen = lock(&sim.seen);
            native += seen.offers.len();
            classic.extend(seen.classic_offers.iter().map(|(offer, _)| offer.clone()));
        }
        (native, classic)
    }

    fn live_leases(&self) -> usize {
        let accounts = ["alice".to_owned(), "frodo".to_owned()];
        self.rig
            .link(|l| l.read(|s| s.live_leases_for(&accounts, &[])))
            .unwrap()
            .len()
    }

    /// Nothing was reserved, granted or offered.
    fn untouched(&self) {
        assert_eq!(self.live_leases(), 0);
        let (native, classic) = self.offers();
        assert_eq!((native, classic.len()), (0, 0));
        let mut games = lock(&self.games);
        for account in ["alice", "frodo"] {
            assert!(!games.account_busy(account).unwrap(), "{account}");
        }
    }

    fn verified(&self, joined: &Joined, node: usize) -> AnyTicket {
        let endpoint = joined.endpoint.as_ref().expect("a ticket");
        let (n, id) = (u8::try_from(node).unwrap(), &self.sims[node].0);
        let context = VerifyContext::new(
            d2_tickets::encode_node_id(id).unwrap(),
            [0x11 + n; 32],
            u32::from(n) + 1,
            self.rig.incarnation(),
            self.rig.hub.hub_unix_ms(),
        );
        verify_any_ticket(&endpoint.ticket, &self.rig.verifier(), &context).unwrap()
    }
}

type Up = fn(&Rig, &str, i32, u8, u8) -> (Node, Conn);

fn seat_of(who: &Principal) -> Seat {
    Seat {
        principal: who.clone(),
        conn: Some(7),
        peer_addr: None,
        alt_peer_addr: None,
    }
}

fn join_in(games: &Mutex<Games>, who: &Principal, name: &str) -> Joined {
    join_hero(games, who, &hero_of(who), name)
}

fn join_hero(games: &Mutex<Games>, who: &Principal, hero: &Selected, name: &str) -> Joined {
    Access::Shared(games)
        .join(hero, &join_req(name, ""), true, true, &seat_of(who))
        .unwrap()
}

fn of_class(who: &Principal, class: u8) -> Selected {
    Selected {
        class,
        ..hero_of(who)
    }
}

/// A guest whose 1.14d client announced class 7.
fn class7_guest(rig: &Rig) -> Principal {
    let Principal::Classic(mut classic) = guest(rig) else {
        panic!("a 1.14d client")
    };
    classic.class7 = true;
    Principal::Classic(classic)
}

fn hero_of(who: &Principal) -> Selected {
    match who {
        Principal::Classic(classic)
            if classic.identity_ref == d2_tickets::identity_ref_from_classic("frodo") =>
        {
            Selected {
                account: "frodo".into(),
                name: "Sting".into(),
                ..hero()
            }
        }
        _ => hero(),
    }
}

fn pc() -> Principal {
    Principal::Owner(identity().into())
}

fn session(player: &Player, channels: u32) -> Principal {
    Principal::Classic(ClassicSession {
        session_key: player.key,
        channels,
        class7: false,
        identity_ref: player.identity,
        gate: Arc::default(),
    })
}

/// A 1.14d client on the account of a D2R player.
fn phone(rig: &Rig) -> Principal {
    session(&owner(rig, "alice", PHONE), SEAT_CHANNELS_KNOWN)
}

/// A 1.14d client with a name and a password alone.
fn guest(rig: &Rig) -> Principal {
    guest_with(rig, SEAT_CHANNELS_KNOWN)
}

fn guest_with(rig: &Rig, channels: u32) -> Principal {
    seed_character(rig, "frodo", "Sting");
    session(&player(rig, "frodo", PHONE + 1), channels)
}

fn gate(who: &Principal) -> Arc<SessionGate> {
    who.gate().unwrap().clone()
}

fn key_of(who: &Principal) -> [u8; 32] {
    let Principal::Classic(classic) = who else {
        panic!("a 1.14d client")
    };
    classic.session_key
}

// ---- the ticket ------------------------------------------------------------------------------------------------------

/// Both heroes may use the developer menu, by the operator's list. That is for their D2R clients.
fn dev_menu_rig() -> Rig {
    Rig::with(HubConfig {
        dev_menu_accounts: ["alice".to_owned(), "frodo".to_owned()].into(),
        ..HubConfig::default()
    })
}

#[test]
fn a_1_14d_player_gets_a_ticket_with_the_very_limits_the_node_was_offered() {
    let policy = ClassicPolicy {
        channels: 0b0111,
        ..ClassicPolicy::default()
    };
    let without_dlc = SEAT_CAP_CLASSIC_114D | SEAT_CAP_EDITION3_WITHOUT_DLC;
    type Who = fn(&Rig) -> Principal;
    let cases: [(Who, u32); 3] = [
        (phone, 0b0111),
        (guest, 0b0111),
        (|rig| guest_with(rig, 0b1010), 0b0010),
    ];
    for (who, channels) in cases {
        let r = Realm::new(dev_menu_rig().switched_on(policy), &[true]);
        r.rig.link(|l| l.dev_menu_grant("alice", None)).unwrap();
        r.rig.link(|l| l.bind("alice", USER)).unwrap();
        let who = who(&r.rig);
        assert_eq!(r.create(&pc(), "Arena"), result::OK);
        let joined = r.join(&who, "Arena");
        assert_eq!(joined.reply.result, result::OK, "{who:?}");
        let bytes = &joined.endpoint.as_ref().unwrap().ticket;
        assert_eq!(bytes.len(), SEAT_TICKET_LEN);
        let ticket = r.verified(&joined, 0);
        let grant = ticket.grant().expect("a v2 ticket");
        let key = key_of(&who);
        let proof = SeatProofKind::SessionKey(key);
        assert_eq!((grant.principal, grant.proof), (Holder::Classic, proof));
        assert_eq!(grant.capabilities.flags, without_dlc, "{who:?}");
        assert_eq!(grant.capabilities.mod_channels, channels, "{who:?}");
        assert_eq!(grant.entitlements, 0);
        let body = ticket.body();
        assert!(!body.dev_menu, "{who:?}");
        // The node was offered the very same limits, and nothing in today's form.
        let (native, classic) = r.offers();
        assert_eq!((native, classic.len()), (0, 1));
        let offer = &classic[0];
        assert_eq!(&offer.grant, grant);
        assert_eq!(offer.offer.lease_id, body.lease_id);
        assert_eq!(offer.offer.identity_ref, body.identity_ref);
        assert_eq!(offer.offer.ticket_nonce_hash, body.nonce_hash());
        let lease = r.rig.lease(i64::try_from(body.lease_id).unwrap());
        assert!(lease.classic);
        assert_eq!(lease.identity_ref, body.identity_ref.to_vec());
        assert_eq!(lease.device_key, Some(key.to_vec()));
    }
}

#[test]
fn a_d2r_player_beside_them_keeps_the_native_form() {
    let r = Realm::one();
    r.rig.link(|l| l.bind("alice", USER)).unwrap();
    assert_eq!(r.create(&pc(), "Arena"), result::OK);
    let joined = r.join(&pc(), "Arena");
    assert_eq!(joined.reply.result, result::OK);
    assert_eq!(joined.endpoint.as_ref().unwrap().ticket.len(), 280);
    assert!(r.verified(&joined, 0).grant().is_none());
    let (native, classic) = r.offers();
    assert_eq!((native, classic.len()), (1, 0));
}

#[test]
fn an_operator_can_keep_1_14d_players_out_of_edition_3() {
    let policy = ClassicPolicy {
        edition3: false,
        ..ClassicPolicy::default()
    };
    let r = Realm::new(Rig::new().switched_on(policy), &[true]);
    let guest = guest(&r.rig);
    assert_eq!(r.create(&pc(), "Arena"), result::OK);
    let joined = r.join(&guest, "Arena");
    let ticket = r.verified(&joined, 0);
    let caps = ticket.grant().unwrap().capabilities;
    assert_eq!(caps.flags, SEAT_CAP_CLASSIC_114D);
}

#[test]
fn a_1_14d_expansion_hero_is_kept_out_of_an_edition_3_game_without_a_hardcore_message() {
    let r = Realm::one();
    let guest = guest(&r.rig);
    assert_eq!(r.create(&pc(), "Arena"), result::OK);
    let expansion = Selected {
        edition: d2_save::d2r::game_version::EXPANSION,
        ..hero_of(&guest)
    };
    let seat = Seat {
        principal: guest.clone(),
        conn: Some(7),
        peer_addr: None,
        alt_peer_addr: None,
    };
    let refused = Access::Shared(&r.games)
        .join(&expansion, &join_req("Arena", ""), true, true, &seat)
        .unwrap();
    assert_eq!(refused.reply.result, result::LOGON_FAILED);
    assert!(refused.endpoint.is_none());
    r.untouched();
    assert_eq!(r.join(&guest, "Arena").reply.result, result::OK);
}

#[test]
fn a_failed_1_14d_join_never_falls_back_to_the_native_form() {
    let r = Realm::one();
    let guest = guest(&r.rig);
    assert_eq!(r.create(&guest, "Arena"), result::OK);
    lock(&r.sim(0).script).ack = false;
    let refused = r.join(&guest, "Arena");
    assert_eq!(refused.reply.result, DOWN);
    assert!(refused.endpoint.is_none());
    let (native, classic) = r.offers();
    assert_eq!((native, classic.len()), (0, 1));
    assert_eq!(r.live_leases(), 0);
    lock(&r.sim(0).script).ack = true;
    assert_eq!(r.join(&guest, "Arena").reply.result, result::OK);
}

// ---- the dev menu channel ----------------------------------------------------------------------------------------------

fn dev_menu_bit() -> u32 {
    d2_tickets::seat_channel_bit("dev-menu").unwrap()
}

fn classic_dev_menu_config() -> HubConfig {
    HubConfig {
        classic_dev_menu_accounts: ["alice".to_owned(), "frodo".to_owned()].into(),
        ..HubConfig::default()
    }
}

/// The channels of the seat `who` gets, after checking that the node was offered the same and no developer flag is set.
fn seated_channels(r: &Realm, who: &Principal) -> u32 {
    assert_eq!(r.create(&pc(), "Arena"), result::OK);
    let joined = r.join(who, "Arena");
    assert_eq!(joined.reply.result, result::OK, "{who:?}");
    let ticket = r.verified(&joined, 0);
    assert!(!ticket.body().dev_menu, "{who:?}");
    let grant = ticket.grant().expect("a v2 ticket");
    let (_, offers) = r.offers();
    assert_eq!(offers.len(), 1);
    assert_eq!(&offers[0].grant, grant);
    grant.capabilities.mod_channels
}

#[test]
fn a_listed_1_14d_account_gets_the_dev_menu_channel_only_when_it_asks_and_policy_allows() {
    let bit = dev_menu_bit();
    let all = SEAT_CHANNELS_KNOWN;
    let cases = [
        (all, all, all),
        (all, bit | 0b11, bit | 0b11),
        (all, 0b11, 0b11),
        (all & !bit, all, all & !bit),
    ];
    for (allowed, asked, granted) in cases {
        let policy = ClassicPolicy {
            channels: allowed,
            ..ClassicPolicy::default()
        };
        let rig = Rig::with(classic_dev_menu_config()).switched_on(policy);
        let r = Realm::new(rig, &[true]);
        let who = guest_with(&r.rig, asked);
        let seated = seated_channels(&r, &who);
        assert_eq!(seated, granted, "{allowed:#x} {asked:#x}");
    }
}

#[test]
fn an_unlisted_1_14d_account_never_gets_the_dev_menu_channel() {
    for who in [phone, guest] {
        let r = Realm::one();
        r.rig.link(|l| l.bind("alice", USER)).unwrap();
        let who = who(&r.rig);
        let channels = seated_channels(&r, &who);
        assert_eq!(channels, SEAT_CHANNELS_KNOWN & !dev_menu_bit(), "{who:?}");
    }
}

#[test]
fn the_d2r_dev_menu_lists_do_not_open_the_1_14d_channel() {
    for who in [phone, guest] {
        let rig = dev_menu_rig().switched_on(ClassicPolicy::default());
        let r = Realm::new(rig, &[true]);
        r.rig.link(|l| l.dev_menu_grant("alice", None)).unwrap();
        r.rig.link(|l| l.dev_menu_grant("frodo", None)).unwrap();
        r.rig.link(|l| l.bind("alice", USER)).unwrap();
        let who = who(&r.rig);
        assert_eq!(seated_channels(&r, &who) & dev_menu_bit(), 0, "{who:?}");
    }
}

#[test]
fn the_1_14d_list_gives_a_d2r_player_no_developer_menu() {
    let rig = Rig::with(classic_dev_menu_config()).switched_on(ClassicPolicy::default());
    let r = Realm::new(rig, &[true]);
    r.rig.link(|l| l.bind("alice", USER)).unwrap();
    assert_eq!(r.create(&pc(), "Arena"), result::OK);
    let joined = r.join(&pc(), "Arena");
    assert_eq!(joined.reply.result, result::OK);
    assert!(!r.verified(&joined, 0).body().dev_menu);
}

// ---- nodes ---------------------------------------------------------------------------------------------------------

#[test]
fn a_1_14d_player_is_refused_on_a_node_that_is_not_ready_before_anything_is_reserved() {
    let r = Realm::new(Rig::classic(), &[false]);
    let everybody = [phone(&r.rig), guest(&r.rig)];
    // D2R players play there as ever.
    assert_eq!(r.create(&pc(), "Arena"), result::OK);
    for who in &everybody {
        assert_eq!(r.create(who, "Second"), DOWN, "{who:?}");
        let refused = r.join(who, "Arena");
        assert_eq!(refused.reply.result, DOWN, "{who:?}");
        assert!(refused.endpoint.is_none());
        r.untouched();
    }
    assert_eq!(r.created_on(), ["n-0"]);
    assert!(lock(&r.games).find("Second").is_none());
    assert_eq!(r.join(&pc(), "Arena").reply.result, result::OK);
}

#[test]
fn a_new_game_of_a_1_14d_player_goes_only_to_a_node_that_takes_the_seat() {
    let r = Realm::new(Rig::classic(), &[false, true, false]);
    let guest = guest(&r.rig);
    for name in ["One", "Two", "Three", "Four"] {
        assert_eq!(r.create(&guest, name), result::OK, "{name}");
    }
    assert_eq!(r.created_on(), ["n-1"; 4]);
    assert_eq!(r.join(&guest, "Four").reply.result, result::OK);
}

#[test]
fn a_1_14d_player_plays_on_a_community_node_that_takes_the_seats() {
    let r = Realm::new(Rig::classic(), &[]);
    let key = r.rig.hub.active_signing_key().unwrap();
    let (phone, guest) = (phone(&r.rig), guest(&r.rig));
    let at = vec!["203.0.113.9:4000".parse().unwrap()];
    let (mut node, conn) = up_community(&r.rig, 9, "Host", 0x44, "eu-fi", "Host", 8, at, None, key);
    let pref = CreatePreference {
        preferred_region: Some(node.id.clone()),
        allow_community: true,
        ..CreatePreference::default()
    };
    let create = |who: &Principal, name: &str| {
        let request = create_req(name, "");
        Access::Shared(&r.games)
            .create_as(who, &hero_of(who), &request, None, true, true, &pref)
            .unwrap()
            .result
    };
    // Its operator did not switch the seats on.
    assert_eq!(create(&guest, "Early"), DOWN);
    drop(conn);
    node = node.announcing();
    let (mut conn, _) = node.connect(&r.rig);
    conn.send(ControlFrame::KeysAck { active_key_id: key });
    let sim = Sim::start(conn);
    assert!(r.rig.hub.online_node(&node.id).unwrap().classic_seats);
    assert_eq!(create(&guest, "Arena"), result::OK);
    for who in [&guest, &phone] {
        assert_eq!(r.join(who, "Arena").reply.result, result::OK, "{who:?}");
    }
    let seen = lock(&sim.seen);
    assert_eq!((seen.creates.len(), seen.classic_offers.len()), (1, 2));
}

#[test]
fn a_hub_without_the_switch_seats_no_1_14d_player_whatever_the_node_announced() {
    let r = Realm::new(Rig::new(), &[true]);
    let everybody = [phone(&r.rig), guest(&r.rig)];
    assert_eq!(r.create(&pc(), "Arena"), result::OK);
    for who in &everybody {
        assert_eq!(r.create(who, "Second"), DOWN, "{who:?}");
        let refused = r.join(who, "Arena");
        assert_eq!(refused.reply.result, result::LOGON_FAILED, "{who:?}");
        assert!(refused.endpoint.is_none());
        r.untouched();
    }
    assert_eq!(r.join(&pc(), "Arena").reply.result, result::OK);
}

#[test]
fn a_realm_without_a_link_does_not_even_look_for_a_1_14d_player() {
    let rig = Rig::new();
    let guest = guest(&rig);
    let service = crate::native::test_service_for(Namespace::Native34);
    let mut games = Games::for_namespace(service.address(), 4000, Namespace::Native34);
    let mut held = Access::Held(&mut games);
    let pref = CreatePreference::default();
    // The answers of a D2R player come out of the lobby, those of a 1.14d player do not.
    for (who, bad_name, unknown) in [
        (pc(), result::GAME_INVALID_NAME, result::JOIN_NO_SUCH_GAME),
        (guest, DOWN, DOWN),
    ] {
        let (hero, request) = (hero_of(&who), create_req("sixteen-letters-", ""));
        let created = held.create_as(&who, &hero, &request, None, true, true, &pref);
        assert_eq!(created.unwrap().result, bad_name, "{who:?}");
        let seat = Seat {
            principal: who,
            conn: Some(7),
            peer_addr: None,
            alt_peer_addr: None,
        };
        let joined = held.join(&hero, &join_req("Nowhere", ""), true, true, &seat);
        assert_eq!(joined.unwrap().reply.result, unknown);
    }
}

// ---- class 7 -------------------------------------------------------------------------------------------------------

#[test]
fn class7_hero_goes_only_to_a_class7_node() {
    let r = Realm::with_nodes(Rig::classic(), &[up_classic, up_class7, up_classic]);
    let who = class7_guest(&r.rig);
    let warlock = of_class(&who, 7);
    for name in ["One", "Two", "Three", "Four"] {
        assert_eq!(r.create_hero(&who, &warlock, name), result::OK, "{name}");
    }
    assert_eq!(r.created_on(), ["n-1"; 4]);
    let joined = join_hero(&r.games, &who, &warlock, "Four");
    assert_eq!(joined.reply.result, result::OK);
}

#[test]
fn no_class7_node_is_servers_down() {
    let r = Realm::one();
    let who = class7_guest(&r.rig);
    let warlock = of_class(&who, 7);
    assert_eq!(r.create(&pc(), "Arena"), result::OK);
    assert_eq!(r.create_hero(&who, &warlock, "Second"), DOWN);
    let refused = join_hero(&r.games, &who, &warlock, "Arena");
    assert_eq!(refused.reply.result, DOWN);
    assert!(refused.endpoint.is_none());
    r.untouched();
    assert_eq!(r.join(&who, "Arena").reply.result, result::OK);
}

/// The flags of the seat a hero of `class` gets from a client and a node that both know class 7.
fn seated_flags(class: u8) -> u32 {
    let r = Realm::with_nodes(Rig::classic(), &[up_class7]);
    let who = class7_guest(&r.rig);
    assert_eq!(r.create(&pc(), "Arena"), result::OK);
    let joined = join_hero(&r.games, &who, &of_class(&who, class), "Arena");
    assert_eq!(joined.reply.result, result::OK, "{class}");
    let ticket = r.verified(&joined, 0);
    let grant = ticket.grant().expect("a v2 ticket");
    let (_, offers) = r.offers();
    assert_eq!(offers.len(), 1);
    assert_eq!(&offers[0].grant, grant);
    grant.capabilities.flags
}

#[test]
fn only_a_class7_hero_gets_the_cap() {
    for class in 0..=7 {
        let cap = seated_flags(class) & SEAT_CAP_CLASS7;
        assert_eq!(cap != 0, class == 7, "{class}");
    }
}

#[test]
fn a_class6_grant_on_a_new_node_has_the_old_flags() {
    let old = SEAT_CAP_CLASSIC_114D | SEAT_CAP_EDITION3_WITHOUT_DLC;
    assert_eq!(seated_flags(6), old);
}

#[test]
fn a_node_that_lost_class7_is_refused_at_mint() {
    let r = Realm::with_nodes(Rig::classic(), &[]);
    let key = r.rig.hub.active_signing_key().unwrap();
    let (mut node, mut conn) = up_class7(&r.rig, "n-0", 1, 0x11, 1);
    conn.send(ControlFrame::KeysAck { active_key_id: key });
    let sim = Sim::start(conn);
    let who = class7_guest(&r.rig);
    let warlock = of_class(&who, 7);
    assert_eq!(r.create_hero(&who, &warlock, "Arena"), result::OK);
    let plan = lock(&r.games)
        .join_begin(&warlock, &join_req("Arena", ""), true, &seat_of(&who))
        .unwrap();
    node.editions &= !d2_link::control::EDITION_MASK_CLASSIC_CLASS7;
    let (mut conn, _) = node.connect(&r.rig);
    conn.send(ControlFrame::KeysAck { active_key_id: key });
    let online = r.rig.hub.online_node(&node.id).unwrap();
    assert_eq!((online.classic_seats, online.classic_class7), (true, false));
    let refused = plan.mint(&warlock, Some(7)).err().expect("no ticket");
    assert_eq!(refused.code, DOWN);
    assert_eq!(r.live_leases(), 0);
    let offered = conn.inbox.drain();
    assert!(offered.is_empty(), "{}", offered.len());
    assert!(lock(&sim.seen).classic_offers.is_empty());
}

// ---- the end of a sign-in ----------------------------------------------------------------------------------------------

#[test]
fn an_ended_sign_in_starts_no_game_and_no_join() {
    let r = Realm::one();
    let guest = guest(&r.rig);
    assert_eq!(r.create(&guest, "Arena"), result::OK);
    gate(&guest).close();
    assert_eq!(r.create(&guest, "Second"), result::LOGON_FAILED);
    let refused = r.join(&guest, "Arena");
    assert_eq!(refused.reply.result, result::LOGON_FAILED);
    assert!(refused.endpoint.is_none());
    assert_eq!(r.created_on(), ["n-0"]);
    r.untouched();
}

/// Runs `ask` while the node holds its answer back, and `meanwhile` in between.
fn while_waiting<T: Send + 'static>(
    r: &Realm,
    what: &str,
    ask: impl FnOnce(Arc<Mutex<Games>>) -> T + Send + 'static,
    meanwhile: impl FnOnce(),
) -> T {
    let (arrived_tx, arrived) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    {
        let mut script = lock(&r.sim(0).script);
        script.arrived = Some(arrived_tx);
        script.gate = Some(gate);
    }
    let games = r.games.clone();
    let asking = thread::spawn(move || ask(games));
    assert_eq!(arrived.recv_timeout(Duration::from_secs(10)), Ok(what));
    meanwhile();
    release.send(()).unwrap();
    let answer = asking.join().unwrap();
    lock(&r.sim(0).script).arrived = None;
    answer
}

#[test]
fn a_join_whose_sign_in_ends_while_the_node_answers_hands_out_no_ticket() {
    let r = Realm::one();
    let guest = guest(&r.rig);
    assert_eq!(r.create(&guest, "Arena"), result::OK);
    let who = guest.clone();
    let refused = while_waiting(
        &r,
        "offer",
        move |games| join_in(&games, &who, "Arena"),
        || gate(&guest).close(),
    );
    assert_eq!(refused.reply.result, result::LOGON_FAILED);
    assert!(refused.endpoint.is_none());
    assert_eq!(r.live_leases(), 0, "the offer is cancelled");
    assert!(!lock(&r.games).account_busy("frodo").unwrap());
}

#[test]
fn a_game_whose_maker_was_signed_out_meanwhile_is_not_theirs() {
    let r = Realm::one();
    let guest = guest(&r.rig);
    let who = guest.clone();
    let result = while_waiting(
        &r,
        "create",
        move |games| {
            let pref = CreatePreference::default();
            let request = create_req("Arena", "");
            Access::Shared(&games)
                .create_as(&who, &hero_of(&who), &request, None, true, true, &pref)
                .unwrap()
                .result
        },
        || gate(&guest).close(),
    );
    assert_eq!(result, result::LOGON_FAILED);
    assert!(!lock(&r.games).account_busy("frodo").unwrap());
}

/// The gate is still open in each case: the grant asks the store.
#[test]
fn a_player_whose_account_changed_after_the_sign_in_gets_no_seat() {
    type Change = fn(&Rig);
    let closed: Change = |rig| drop(rig.link(|l| l.account_close("alice")).unwrap().unwrap());
    let banned: Change = |rig| rig.link(|l| l.hub.ban(&USER));
    let unbound: Change = |rig| {
        rig.link(|l| l.unbind("alice")).unwrap();
    };
    for (what, change) in [("closed", closed), ("banned", banned), ("unbound", unbound)] {
        let r = Realm::one();
        let phone = phone(&r.rig);
        assert_eq!(r.create(&phone, "Arena"), result::OK);
        change(&r.rig);
        assert!(!gate(&phone).is_closed());
        let refused = r.join(&phone, "Arena");
        assert_eq!(refused.reply.result, result::LOGON_FAILED, "{what}");
        assert!(refused.endpoint.is_none());
        r.untouched();
    }
}
