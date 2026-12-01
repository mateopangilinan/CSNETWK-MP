import copy
import unittest
from collections import Counter
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import game
import main
import network
from protocol import Kind, REASONS, card_commit


def make_game():
    boards = ('Gizah', 'Olympia', 'Rhodos', 'Babylon')
    assignments = {
        peer: dict(seat=peer - 1, wonder_board=name, wonder_side='A')
        for peer, name in enumerate(boards, 1)
    }
    return game.Game(game.Catalog(), [1, 2, 3, 4], assignments)


def make_peer():
    args = main.parser().parse_args(['--room', 'regression', '--name', 'test', '--bot'])
    peer = main.Peer(args, network.Timers(), sink=lambda message: None)
    peer.identity = 1
    peer.live = {1, 2, 3, 4}
    peer.game = make_game()
    peer.view = copy.deepcopy(peer.game)
    return peer


def build_baths(seller_seat=0):
    return dict(
        age=1, turn=1, action='BUILD', card_id='Baths',
        cost_paid=dict(coins=2, resources_bought=[
            dict(from_seat=seller_seat, resource='STONE', qty=1),
        ]),
    )


class DisconnectTests(unittest.TestCase):
    def test_every_disconnect_reason_removes_its_sender(self):
        for reason in REASONS:
            with self.subTest(reason=reason):
                app = SimpleNamespace(drop=Mock())
                self.assertTrue(network.handle_liveness(
                    app, 2, Kind.DISCONNECT, dict(reason=reason)))
                self.assertEqual(app.drop.call_args.args[:2], (2, reason))

    def test_removing_a_remote_peer_does_not_announce_our_departure(self):
        for reason in ('TIMEOUT', 'PROTOCOL_VIOLATION'):
            with self.subTest(reason=reason):
                app = make_peer()
                app.emit = Mock()
                app.drop(2, reason, 'verified remote failure')
                self.assertEqual(app.live, {1, 3, 4})
                self.assertFalse(app.aborted)
                app.emit.assert_not_called()

    def test_losing_quorum_still_announces_our_own_departure(self):
        app = make_peer()
        app.live.remove(4)
        app.game.live.remove(4)
        app.emit = Mock()
        app.drop(2, 'TIMEOUT', 'verified remote failure')
        self.assertTrue(app.aborted)
        app.emit.assert_called_once_with(Kind.DISCONNECT, dict(reason='QUORUM_LOST'))


class PurchaseTests(unittest.TestCase):
    def setUp(self):
        self.app = make_peer()

    def test_matching_build_receipt_is_accepted(self):
        self.app.bought[2] = Counter(STONE=1)
        game.validate_purchases(self.app, 2, build_baths())

    def test_public_purchase_without_resource_buy_is_rejected(self):
        with self.assertRaises(ValueError):
            game.validate_purchases(self.app, 2, build_baths())

    def test_public_seller_substitution_is_rejected(self):
        self.app.view.boards[3].built.append((1, 'Stone Pit'))
        self.app.bought[2] = Counter(STONE=1)
        # Both neighbors can sell Stone, but the private purchase was from us.
        with self.assertRaises(ValueError):
            game.validate_purchases(self.app, 2, build_baths(seller_seat=2))

    def test_accepted_purchase_cannot_be_hidden_by_a_discard(self):
        self.app.bought[2] = Counter(STONE=1)
        with self.assertRaises(ValueError):
            game.validate_purchases(
                self.app, 2, dict(age=1, turn=1, action='DISCARD'))

    def test_matching_wonder_stage_purchase_is_accepted(self):
        self.app.view.boards[1].built.append((1, 'Lumber Yard'))
        self.app.bought[2] = Counter(WOOD=1)
        game.validate_purchases(
            self.app, 2, dict(age=1, turn=1, action='WONDER_STAGE', stage_index=1))

    def test_queries_and_buys_after_the_public_action_are_rejected(self):
        self.app.age = self.app.turn = 1
        self.app.inbox[Kind.ACTION_ANNOUNCE, 1, 1][2] = build_baths()
        self.app.bought[2] = Counter(STONE=1)
        for kind in (Kind.RESOURCE_QUERY, Kind.RESOURCE_BUY):
            with self.subTest(kind=kind):
                game.resource_receive(
                    self.app, 2, kind, dict(resource='STONE', qty=1, coins=2))
                self.assertEqual(self.app.errors[-1]['code'], 'OUT_OF_PHASE')
                self.assertEqual(self.app.bought[2], Counter(STONE=1))

    def test_resource_buy_and_validation_do_not_credit_coins_twice(self):
        self.app.sent_offers[2, 'STONE'] = dict(qty_available=1, price_per_unit=2)
        network_coins = {peer: board.coins for peer, board in self.app.game.boards.items()}
        game.resource_receive(
            self.app, 2, Kind.RESOURCE_BUY, dict(resource='STONE', qty=1, coins=2))
        announcement = build_baths()
        game.validate_purchases(self.app, 2, announcement)
        self.assertEqual(
            {peer: board.coins for peer, board in self.app.game.boards.items()}, network_coins)
        self.app.game.apply_round(
            1, 1, {2: announcement}, {2: 'Baths'}, {}, snapshot=self.app.view)
        self.assertEqual(self.app.game.boards[1].coins, 5)
        self.assertEqual(self.app.game.boards[2].coins, 1)


class CommitTimeoutTests(unittest.IsolatedAsyncioTestCase):
    async def run_turn(self, missing_twice=False, timed_out_selection=False):
        app = make_peer()
        app.age = app.turn = 1
        names = {1: 'Baths', 2: 'Altar', 3: 'Theater', 4: 'Clay Pool'}
        app.hands = {peer: [name] * 7 for peer, name in names.items()}
        original_hands = copy.deepcopy(app.hands)
        app.choose = AsyncMock(return_value=('Baths', 'DISCARD'))
        if timed_out_selection:
            app.skipped_choice = (1, 1)
        commit_windows = 0
        nonce = '00' * 32

        async def barrier(kind, timeout, age=0, turn=0, mode='drop', expected=None):
            nonlocal commit_windows
            peers = set(app.live)
            if kind == Kind.CARD_COMMIT:
                commit_windows += 1
                if not timed_out_selection and (commit_windows == 1 or missing_twice):
                    peers.discard(4)
                # A first miss must not consume cards or apply any player's action.
                self.assertEqual(app.hands, original_hands)
                self.assertTrue(all(board.coins == 3 for board in app.game.boards.values()))
                result = {
                    peer: dict(age=1, turn=1,
                               commitment=card_commit(names[peer], 'DISCARD', nonce))
                    for peer in peers if peer != app.identity
                }
            elif kind == Kind.CARD_REVEAL:
                result = {
                    peer: dict(age=1, turn=1, action='DISCARD', nonce=nonce)
                    for peer in peers if peer != app.identity
                }
            elif kind == Kind.ACTION_ANNOUNCE:
                result = {
                    peer: dict(age=1, turn=1, action='DISCARD')
                    for peer in peers if peer != app.identity
                }
            else:
                self.fail(f'Unexpected barrier: {kind}')
            if app.identity in peers:
                result[app.identity] = app.inbox[kind, age, turn][app.identity]
            return result

        app.barrier = AsyncMock(side_effect=barrier)
        with patch.object(game, 'pass_hands', new_callable=AsyncMock) as passed:
            await game.draft_turn(app)
        return app, commit_windows, passed, original_hands

    async def test_first_miss_retries_without_bypassing_a_live_seat(self):
        app, windows, passed, original_hands = await self.run_turn()
        self.assertEqual(windows, 2)
        self.assertEqual(app.live, {1, 2, 3, 4})
        self.assertEqual(passed.call_args.args[1], app.live)
        self.assertEqual(app.hands, original_hands)
        self.assertTrue(all(board.coins == 6 for board in app.game.boards.values()))

    async def test_two_missed_windows_remove_only_the_silent_peer(self):
        app, windows, passed, original_hands = await self.run_turn(missing_twice=True)
        self.assertEqual(windows, 2)
        self.assertEqual(app.live, {1, 2, 3})
        self.assertEqual(passed.call_args.args[1], app.live)
        self.assertEqual(app.hands[4], original_hands[4])
        self.assertEqual(app.game.boards[4].coins, 3)
        self.assertFalse(app.aborted)

    async def test_timed_out_selection_performs_a_real_discard(self):
        app, windows, passed, _ = await self.run_turn(timed_out_selection=True)
        self.assertEqual(app.inbox[Kind.CARD_REVEAL, 1, 1][1]['action'], 'DISCARD')
        self.assertEqual(app.inbox[Kind.ACTION_ANNOUNCE, 1, 1][1]['action'], 'DISCARD')
        self.assertEqual(app.game.boards[1].coins, 6)
        self.assertIn(1, passed.call_args.args[1])


if __name__ == '__main__':
    unittest.main()
