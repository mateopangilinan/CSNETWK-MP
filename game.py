# Apply the card-drafting rules and coordinate each game's turn procedures.
# Catalog interprets Python card data; Stream/setup derive the common shuffled deal.
# Board, Payment and Game validate builds and compute effects, military and scores.
# The final functions use app (main.Peer's session state) to negotiate trades and
# run commit/reveal/announce/pass steps through the existing application barriers.
# Player input stays in main.py and UDP reliability/liveness stays in network.py.
# RFC rules and necessary encoding choices are recorded in docs/rfc-profile.md.
import asyncio
import copy
import hashlib
import re
import secrets
import time
from collections import Counter
from dataclasses import dataclass, field

if __package__:
    from .card_data import CARDS, WONDERS
    from .protocol import Kind, RESOURCES, canonical, card_commit, ordinal
    from . import network
else:
    from card_data import CARDS, WONDERS
    from protocol import Kind, RESOURCES, canonical, card_commit, ordinal
    import network


# Internal signal used by application barriers and gameplay to stop cleanly.
class SessionEnded(RuntimeError):
    pass


# Card interpretation and deck composition

def cost(text):
    # Convert printed costs such as "2 Wood, 1 coin" into separate quantities.
    resources = Counter()
    coins = 0
    for qty, name in re.findall(r'(\d+)\s+(Wood|Ore|Clay|Stone|Glass|Papyrus|Textile|coins?)', text, re.I):
        if name.lower().startswith('coin'):
            coins += int(qty)
        else:
            resources[name.upper()] += int(qty)
    return coins, resources



def production(effect):
    m = re.search(r'Produces (\d+) (of: )?([^;(]+)', effect)
    if not m:
        return []
    # One tuple is ONE source: ('WOOD', 'ORE') means choose one, not produce both.
    options = []
    for resource in RESOURCES:
        if re.search(r'\b'+resource+r'\b', m[3], re.I):
            options.append(resource)
    return [tuple(options)] * int(m[1])



def points(effect):
    # Variable commercial/Guild scoring is handled by Game.score below.
    m = re.search(r'(\d+) Victory Point', effect)
    if m:
        return int(m[1])
    else:
        return 0



# Extract a printed military-shield count, including a shield effect combined with other
# Wonder effects. Return zero when the description does not grant shields.
def shields(effect):
    m = re.search(r'(\d+) Military Shield', effect)
    if m:
        return int(m[1])
    else:
        return 0



def science(effect):
    if not effect.startswith('Science symbol:'):
        return None
    # "Player's choice" has no fixed symbol; scoring will optimize that wildcard.
    for symbol in ('TABLET', 'COMPASS', 'GEAR'):
        if symbol.lower() in effect.lower():
            return symbol
    return 'WILD'



def special(effect):
    # Translate the workbook's special Wonder descriptions into engine ability names.
    if 'Once per Age' in effect:
        return 'ONE_FREE_PER_AGE'
    if 'discard pile' in effect:
        return 'PLAY_DISCARDED'
    if 'final unplayed card' in effect:
        return 'PLAY_LAST_CARD'
    if 'choose one Guild' in effect:
        return 'COPY_GUILD'
    return None



class Catalog:
    def __init__(self):
        # Import Python constants directly; no JSON, workbook or other asset is read.
        # Age belongs in the key because names such as "Glassworks" recur in Ages.
        # Give each catalog its own mutable copies, just as loading JSON used to do.
        self.cards = {}
        self.names = set()
        self.guilds = []
        for card in copy.deepcopy(CARDS):
            key = (card['age'], card['name'])
            self.cards[key] = card
            self.names.add(card['name'])
            if card['color'] == 'PURPLE':
                self.guilds.append(card['name'])
        self.guilds.sort()
        self.wonders = copy.deepcopy(WONDERS)

    # Look up the exact card definition for an Age and opaque card name. Using both keys
    # distinguishes names that occur in multiple Ages without changing the wire
    # identifier.
    def card(self, age, name):
        return self.cards[age, name]

    # Repeat each card according to its player-count column, add the selected Guilds for
    # Age III, and check the resulting deck contains exactly seven cards per player before
    # shuffling.
    def deck(self, age, players, guilds):
        result = []
        for (a, name), c in sorted(self.cards.items()):
            if a == age and c['counts'] is not None:
                # Index 0 represents three players; index 4 represents seven.
                result.extend([name]*c['counts'][players-3])
        if age == 3:
            result.extend(guilds)
        if len(result) != players*7:
            # Catch missing or incorrectly edited definitions before anyone is dealt.
            raise ValueError(f'Workbook deck Age {age}, {players}p has {len(result)} cards, expected {players*7}')
        return result


# Shared deterministic setup

class Stream:
    def __init__(self, seed, age):
        # Domain separation gives each Age its own reproducible random sequence.
        self.key = seed + b'7WD/deck/' + bytes([age])
        self.counter = 0

    def below(self, n):
        # Rejection sampling removes the bias that plain "digest % n" can introduce.
        limit = 2**256 - (2**256 % n)
        while True:
            b = hashlib.sha256(self.key + self.counter.to_bytes(8, 'big')).digest()
            self.counter += 1
            v = int.from_bytes(b, 'big')
            if v < limit:
                return v % n

    def shuffle(self, values):
        # Fisher-Yates swaps each position with an equally likely earlier position.
        # Copy the input so constructing one deck cannot mutate the catalog.
        result = list(values)
        for i in range(len(result)-1, 0, -1):
            j = self.below(i+1)
            result[i], result[j] = result[j], result[i]
        return result



def setup(catalog, nonces, both_sides=False):
    # Sort by manifest peer ID, never by message arrival order, to agree on one seed.
    nonce_bytes = b''
    for peer in sorted(nonces):
        nonce_bytes += nonces[peer]
    seed = hashlib.sha256(nonce_bytes).digest()
    ring = sorted(nonces, key=lambda p: hashlib.sha256(seed+bytes([p])).digest())
    # Sorting hashes selects an order without giving any peer authority to choose it.
    wonders = sorted(catalog.wonders, key=lambda n: hashlib.sha256(seed+n.encode('utf-8')).digest())
    assignments = {}
    for seat, peer in enumerate(ring):
        name = wonders[seat]
        # The final digest byte's lowest bit chooses A/B only when everyone enabled it.
        side = 'A'
        if both_sides:
            side_hash = hashlib.sha256(seed+name.encode('utf-8')+b'side').digest()
            if side_hash[-1] & 1:
                side = 'B'
        assignments[peer] = dict(seat=seat, wonder_board=name, wonder_side=side)
    guilds = sorted(catalog.guilds, key=lambda n: hashlib.sha256(seed+n.encode('utf-8')).digest())[:len(ring)+2]
    # Each peer builds all three decks locally; no DEAL message or dealer is needed.
    decks = {}
    for age in (1, 2, 3):
        deck = catalog.deck(age, len(ring), guilds)
        decks[age] = Stream(seed, age).shuffle(deck)
    return seed, ring, assignments, guilds, decks


# Public board rules and scoring

@dataclass
class Board:
    # Public information for one player; private hand cards live in Peer instead.
    peer: int
    seat: int
    wonder: str
    side: str
    coins: int = 3  # Everyone starts with three coins.
    built: list = field(default_factory=list)
    stages: int = 0
    tokens: list = field(default_factory=list)  # Military victories/losses across Ages.



@dataclass(frozen=True)
class Payment:
    # coins includes bank fees and purchases; buys identifies each paid neighbor.
    coins: int
    buys: tuple = ()  # (seller peer, resource, qty)



# Count the fixed symbols, then try each possible assignment of wildcard symbols. Keep
# only the highest square-plus-set score; this avoids relying on a player-selected
# wildcard value.
def science_score(symbols, wild=0):
    counts = Counter(symbols)
    wild += counts.pop('WILD', 0)
    best = 0
    # Try every distribution of wildcards among Tablet, Compass and Gear.
    for extra_tablets in range(wild + 1):
        for extra_compasses in range(wild - extra_tablets + 1):
            extra_gears = wild - extra_tablets - extra_compasses
            tablets = counts['TABLET'] + extra_tablets
            compasses = counts['COMPASS'] + extra_compasses
            gears = counts['GEAR'] + extra_gears
            # Each symbol scores its square. A complete set adds seven points.
            complete_sets = min(tablets, compasses, gears)
            score = tablets**2 + compasses**2 + gears**2 + 7 * complete_sets
            best = max(best, score)
    return best



class Game:
    # Create one public Board per assigned peer and remember which peers remain live. Keep
    # the event log and already-applied keys separately so replayed network messages
    # cannot repeat game effects.
    def __init__(self, catalog, ring, assignments):
        self.catalog = catalog
        self.ring = list(ring)
        self.live = set(ring)
        self.boards = {}
        for peer, assignment in assignments.items():
            self.boards[peer] = Board(peer, assignment['seat'], assignment['wonder_board'], assignment['wonder_side'])
        self.log = []
        self.applied = set()  # Prevent applying the same turn or military result twice.
        self.discards = []  # internal reconstruction; never rendered in normal UI

    def neighbors(self, peer):
        # Skip disconnected seats but preserve the original ring and seat numbers.
        active = []
        for player in self.ring:
            if player in self.live:
                active.append(player)
        index = active.index(peer)
        return active[(index-1) % len(active)], active[(index+1) % len(active)]

    def stages(self, peer):
        # Only completed stages grant effects; unbuilt future stages grant nothing.
        b = self.boards[peer]
        return self.catalog.wonders[b.wonder][b.side]['stages'][:b.stages]

    # Collect effect descriptions from built structures and completed Wonder stages. Later
    # helpers inspect this combined list for science, shields and special abilities.
    def effects(self, peer):
        b = self.boards[peer]
        effects = []
        for key in b.built:
            effects.append(self.catalog.card(*key)['effect'])
        for stage in self.stages(peer):
            effects.append(stage['effect'])
        return effects

    # Look through active effects for the requested special ability. Unbuilt Wonder stages
    # are excluded by effects(), so they cannot grant an ability early.
    def has(self, peer, ability):
        return any(special(e) == ability for e in self.effects(peer))

    # Represent each production unit as a tuple of permitted resource choices. Include the
    # starting resource, then filter out non-sellable production when a neighbor is asking
    # to buy.
    def sources(self, peer, sellable=False):
        b = self.boards[peer]
        result = [(self.catalog.wonders[b.wonder][b.side]['resource'],)]
        # Brown/Grey and the starting resource can be sold; special production cannot.
        for key in b.built:
            c = self.catalog.card(*key)
            if not sellable or c['color'] in {'BROWN', 'GREY'}:
                result += production(c['effect'])
        if not sellable:
            for s in self.stages(peer):
                result += production(s['effect'])
        return result

    def price(self, buyer, seller, resource):
        # Discounts belong to the BUYER and depend on which neighbor is selling.
        left, right = self.neighbors(buyer)
        names = {key[1] for key in self.boards[buyer].built}
        if resource in RESOURCES[:4]:
            # Olympia B discounts raw materials on either side after its first stage.
            board = self.boards[buyer]
            if board.wonder == 'Olympia' and board.side == 'B' and board.stages >= 1:
                return 1
            if seller == left and 'West Trading Post' in names:
                return 1
            if seller == right and 'East Trading Post' in names:
                return 1
        elif 'Marketplace' in names:
            return 1
        return 2

    def available(self, peer, resource):
        # This is a single-resource upper bound; _can_cover checks combined purchases.
        return sum(resource in options for options in self.sources(peer, True))

    # Search resource allocations one source at a time. Each state stores remaining needs
    # and its cheapest purchase plan; never spend the same flexible source twice. Return
    # None if no complete plan fits the current treasury.
    def _pay_resources(self, peer, need, bank, excluded=()):
        # DP: each flexible source supplies at most ONE alternative per purchase.
        # A state maps remaining resource needs to the cheapest plan found so far.
        initial = tuple(need[r] for r in RESOURCES)
        states = {initial: (0, ())}
        sources = []
        for options in self.sources(peer):
            sources.append((None, options))
        for seller in self.neighbors(peer):
            if seller not in excluded:
                for options in self.sources(seller, True):
                    sources.append((seller, options))
        for seller, options in sources:
            updated = dict(states)  # Keeping the old state also permits not using a source.
            for remaining, (coins, buys) in states.items():
                for resource in options:
                    index = RESOURCES.index(resource)
                    if not remaining[index]:
                        continue
                    new = list(remaining)
                    new[index] -= 1
                    if seller is None:
                        price = 0
                        purchases = buys
                    else:
                        price = self.price(peer, seller, resource)
                        purchases = buys + ((seller, resource),)
                    candidate = (coins+price, purchases)
                    new = tuple(new)
                    # Equal-cost plans use tuple ordering so every peer breaks ties alike.
                    if new not in updated or candidate < updated[new]:
                        updated[new] = candidate
            states = updated
        result = states.get((0,)*7)
        # A zero remainder means every resource is covered; the treasury must cover coins.
        if result is None or result[0]+bank > self.boards[peer].coins:
            return None
        coins, units = result
        counts = Counter(units)
        purchases = []
        for (seller, resource), quantity in sorted(counts.items()):
            purchases.append((seller, resource, quantity))
        return Payment(coins + bank, tuple(purchases))

    # Check the requested action before the player commits to it. A structure must exist
    # in this Age and not duplicate a built name; a Wonder must have a next stage. Apply
    # the RFC's chain-only exception for zero-payment structures.
    def payment(self, peer, age, card=None, wonder=False, excluded=()):
        # Return a legal plan before commitment, or None if the action is unavailable.
        b = self.boards[peer]
        if wonder:
            # stages is a count, so it also indexes the next unbuilt stage in the list.
            stages = self.catalog.wonders[b.wonder][b.side]['stages']
            if b.stages == len(stages):
                return None
            bank, need = cost(stages[b.stages]['cost'])
        else:
            prior = {name for _, name in b.built}
            if (age, card) not in self.catalog.cards or card in prior:
                return None
            c = self.catalog.card(age, card)
            chains = {n.strip() for n in c['chain_from'].split(',')}
            if chains & prior:
                # Any satisfied chain predecessor bypasses the printed build cost.
                return Payment(0)
            bank, need = cost(c['cost'])
        regular = self._pay_resources(peer, need, bank, excluded)
        # Section 7.8 rejects every zero-payment BUILD without a satisfied chain.
        # Chained builds returned above. This also excludes printed Free cards
        # and fully self-produced builds from local choices when they have no chain.
        if not wonder and regular is not None and regular.coins == 0:
            return None
        return regular

    def public_payment(self, payment):
        # Internal plans use peer IDs; the RFC payment payload uses original seats.
        purchases = []
        for seller, resource, quantity in payment.buys:
            purchases.append(dict(from_seat=self.boards[seller].seat, resource=resource, qty=quantity))
        return dict(coins=payment.coins, resources_bought=purchases)

    # Independently verify the payment claimed in a BUILD announcement. Reconstruct seller
    # capacities, remaining own production and total prices rather than requiring the
    # sender to use our preferred cheapest plan.
    def validate_payment(self, peer, age, name, reported):
        # Accept any legal allocation, not only this client's cheapest allocation.
        b = self.boards[peer]
        prior = {built_name for _, built_name in b.built}
        if name in prior:
            raise ValueError('duplicate structure')
        c = self.catalog.card(age, name)
        bank, need = cost(c['cost'])
        if reported == dict(coins=0, resources_bought=[]):
            # Enforce the literal chain-only rule in §§7.8 and 7.11 on receipt too.
            chains = {n.strip() for n in c['chain_from'].split(',')}
            if chains & prior:
                return Payment(0)
            raise ValueError('illegal zero-cost BUILD: chain_from has no previously built predecessor')
        buys = Counter()
        for purchase in reported['resources_bought']:
            sellers = [p for p in self.neighbors(peer) if self.boards[p].seat == purchase['from_seat']]
            if len(sellers) != 1:
                raise ValueError('purchase from a non-neighbor')
            buys[sellers[0], purchase['resource']] += purchase['qty']
        price = bank
        for seller in self.neighbors(peer):
            required = Counter()
            for (buyer_seller, resource), quantity in buys.items():
                if buyer_seller == seller:
                    required[resource] = quantity
            if not self._can_cover(self.sources(seller, True), required):
                # One flexible source must not be sold as two resources to the same buyer.
                raise ValueError('seller production overcommitted')
            for r, n in required.items():
                need[r] -= n
                if need[r] < 0:
                    raise ValueError('bought unnecessary resources')
                price += n*self.price(peer, seller, r)
        if price != reported['coins'] or price > b.coins or not self._can_cover(self.sources(peer), need):
            raise ValueError('invalid or unaffordable payment')
        purchases = []
        for (seller, resource), quantity in sorted(buys.items()):
            purchases.append((seller, resource, quantity))
        return Payment(price, tuple(purchases))

    def validate_action(self, peer, age, announcement):
        # Share the same transaction checks between immediate receipt and round application.
        if announcement['action'] == 'BUILD':
            return self.validate_payment(peer, age, announcement['card_id'], announcement['cost_paid'])
        if announcement['action'] == 'WONDER_STAGE':
            if announcement['stage_index'] != self.boards[peer].stages+1:
                raise ValueError('wrong Wonder stage index')
            payment = self.payment(peer, age, wonder=True)
            if payment is None:
                raise ValueError('unaffordable Wonder stage')
            return payment
        return None

    # Ignore coin prices and answer only whether these production sources can meet a
    # resource bundle. Retain alternative remainders so a flexible source is counted as
    # one choice, not every listed resource.
    @staticmethod
    def _can_cover(sources, need):
        # Feasibility-only version of the allocation search: no prices or sellers needed.
        states = {tuple(max(0, need[r]) for r in RESOURCES)}
        for options in sources:
            updated = set(states)
            for remaining in states:
                for resource in options:
                    index = RESOURCES.index(resource)
                    if remaining[index]:
                        new = list(remaining)
                        new[index] -= 1
                        updated.add(tuple(new))
            states = updated
        return (0,)*7 in states

    def shields(self, peer):
        return sum(shields(e) for e in self.effects(peer))

    def count(self, peer, colors):
        return sum(self.catalog.card(*key)['color'] in colors for key in self.boards[peer].built)

    # Calculate immediate income from a newly applied effect. Fixed coin grants are read
    # directly; count-based grants inspect the specified own or neighboring boards. Final
    # victory points are handled by score().
    def _coin_gain(self, peer, effect):
        m = re.search(r'Gain (\d+) coins? immediately', effect)
        if m:
            gain = int(m[1])
        else:
            gain = 0
        left, right = self.neighbors(peer)
        if 'for each' in effect and effect.startswith('Gain'):
            # Count-based coin effects are paid when built; their VP is scored later.
            qty = int(re.search(r'Gain (\d+)', effect)[1])
            if 'Wonder stage' in effect:
                gain += qty*self.boards[peer].stages
            else:
                colors = {c for c in ('BROWN', 'GREY', 'YELLOW') if c.lower() in effect.lower()}
                if 'neighbor' in effect:
                    targets = (left, peer, right)
                else:
                    targets = (peer,)
                gain += qty*sum(self.count(p, colors) for p in targets)
        return gain

    # Validate all actions against the same pre-turn snapshot, then update boards in
    # stable peer-ID order. Apply purchases, builds/discards and immediate income once,
    # followed by the documented deterministic bonus-Wonder effects.
    def apply_round(self, age, turn, announcements, selected, leftover, snapshot=None):
        key = ('turn', age, turn)
        if key in self.applied:
            raise ValueError('round already applied')
        if snapshot is not None:
            before = snapshot
        else:
            before = copy.deepcopy(self)
        # Validate EVERY payment against the pre-turn board before changing any board.
        payments = {}
        for p, a in announcements.items():
            payment = before.validate_action(p, age, a)
            if payment is not None:
                payments[p] = payment
        effects = []
        # Apply in a fixed order, so network arrival order cannot change the public log.
        for p in sorted(announcements):
            a, b = announcements[p], self.boards[p]
            if p in payments:
                # Deduct the buyer's full payment, transfer only purchase coins to
                # sellers. Printed costs paid to the bank leave the game.
                payment = payments[p]
                b.coins -= payment.coins
                for seller, resource, n in payment.buys:
                    # Price is determined before simultaneous tableau changes.
                    self.boards[seller].coins += n*before.price(p, seller, resource)
            if a['action'] == 'BUILD':
                # A structure contributes its printed effect. A stage contributes
                # the newly completed stage's effect; a discard instead grants three coins.
                b.built.append((age, a['card_id']))
                effects.append((p, self.catalog.card(age, a['card_id'])['effect']))
            elif a['action'] == 'WONDER_STAGE':
                b.stages += 1
                effects.append((p, self.stages(p)[-1]['effect']))
            else:
                b.coins += 3
                self.discards.append((age, selected[p]))
            self.log.append(dict(event='ACTION_ANNOUNCE', peer=p, **a))
        for p, effect in effects:
            # All ordinary structures now exist before simultaneous count-based effects.
            self.boards[p].coins += self._coin_gain(p, effect)
        # Wire schemas cannot express an optional second action; see decisions.
        for p, effect in effects:
            if special(effect) == 'PLAY_DISCARDED':
                # The documented local profile chooses a bonus card deterministically.
                built_names = {name for _, name in self.boards[p].built}
                eligible = []
                for card in self.discards:
                    if card[1] not in built_names:
                        eligible.append(card)
                if eligible:
                    chosen = min(eligible, key=lambda k: (k[1], k[0]))
                    self.discards.remove(chosen)
                    self.boards[p].built.append(chosen)
                    self.boards[p].coins += self._coin_gain(p, self.catalog.card(*chosen)['effect'])
                    self.log.append(dict(event='WONDER_EFFECT', peer=p, ability='PLAY_DISCARDED', card_id=chosen[1]))
        # Section 7.8 sets the final unused card aside with no effect. In particular,
        # Babylon B cannot build it, and Halikarnassus cannot recover it later.
        # The leftover argument remains accepted for callers that track that card.
        self.applied.add(key)

    # Resolve each live player against both current neighbors at the end of an Age. Record
    # victory, defeat or tie tokens locally and append matching public log entries; reject
    # a second resolution of the same Age.
    def military(self, age):
        if ('military', age) in self.applied:
            raise ValueError('military already resolved')
        for p in sorted(self.live):
            tokens = []
            for neighbor in self.neighbors(p):
                delta = self.shields(p)-self.shields(neighbor)
                if delta > 0:
                    tokens.append(2*age-1)  # Victory: +1, +3 or +5 for this Age.
                elif delta < 0:
                    tokens.append(-1)
                else:
                    tokens.append(0)
            self.boards[p].tokens.extend(tokens)
            self.log.append(dict(event='AGE_END', age=age, peer=p, shields=self.shields(p), tokens=tokens))
        self.applied.add(('military', age))

    # Evaluate the particular Guild against the board colors, stages or defeat tokens
    # named by its effect. Scientists Guild returns no Guild-category points here because
    # its symbol is included in the science calculation.
    def _guild(self, peer, name):
        # Most Guilds count neighboring colors; the remaining ones have special targets.
        left, right = self.neighbors(peer)
        colors = {'Workers Guild': ('BROWN', 1), 'Craftsmens Guild': ('GREY', 2),
                  'Traders Guild': ('YELLOW', 1), 'Philosophers Guild': ('GREEN', 1),
                  'Spies Guild': ('RED', 1), 'Magistrates Guild': ('BLUE', 1)}
        if name in colors:
            color, multiplier = colors[name]
            return multiplier*(self.count(left, {color})+self.count(right, {color}))
        if name == 'Shipowners Guild':
            # These exceptions count the owner's cards, neighbors' defeat tokens,
            # or built stages across all three relevant boards instead of one color.
            return self.count(peer, {'BROWN', 'GREY', 'PURPLE'})
        if name == 'Strategists Guild':
            defeats = 0
            for neighbor in (left, right):
                defeats += self.boards[neighbor].tokens.count(-1)
            return defeats
        if name == 'Builders Guild':
            return sum(self.boards[p].stages for p in (left, peer, right))
        return 0  # Scientists Guild is counted in science exactly once.

    # Read the final public board and compute seven named score categories. Count
    # commercial cards at final board state, optimize wildcard science and copied Guild
    # benefits, then sum the categories into total.
    def score(self, peer):
        # Recompute all seven categories from the public board instead of trusting a total.
        b = self.boards[peer]
        symbols = []
        for effect in self.effects(peer):
            symbol = science(effect)
            if symbol:
                symbols.append(symbol)
        scientific = science_score(symbols)
        commercial = 0
        # Only these commercial structures score variable final VP. Their coin
        # income was applied during construction and must not be awarded again here.
        for key in b.built:
            c = self.catalog.card(*key)
            if c['color'] != 'YELLOW':
                continue
            if c['name'] == 'Arena':
                commercial += b.stages
            elif c['name'] == 'Chamber of Commerce':
                commercial += 2*self.count(peer, {'GREY'})
            elif c['name'] == 'Haven':
                commercial += self.count(peer, {'BROWN'})
            elif c['name'] == 'Lighthouse':
                commercial += self.count(peer, {'YELLOW'})
        # Collect points from built Guilds, civilian cards and completed Wonder stages.
        guilds = 0
        civilian = 0
        for age, name in b.built:
            card = self.catalog.card(age, name)
            if name in self.catalog.guilds:
                guilds += self._guild(peer, name)
            if card['color'] == 'BLUE':
                civilian += points(card['effect'])
        wonder = 0
        for stage in self.stages(peer):
            wonder += points(stage['effect'])
        if self.has(peer, 'COPY_GUILD'):
            # Choose the best neighboring Guild; copied science contributes its improvement.
            candidates = set()
            for neighbor in self.neighbors(peer):
                for age, name in self.boards[neighbor].built:
                    if name in self.catalog.guilds:
                        candidates.add(name)
            best_copy = 0
            for name in candidates:
                if name == 'Scientists Guild':
                    copy_score = science_score(symbols, 1) - scientific
                else:
                    copy_score = self._guild(peer, name)
                if copy_score > best_copy:
                    best_copy = copy_score
            guilds += best_copy
        result = dict(military=sum(b.tokens), treasury=b.coins//3,
                      wonder=wonder, civilian=civilian,
                      scientific=scientific, commercial=commercial, guilds=guilds)
        result['total'] = sum(result.values())
        return result

    # Build the final list from live players while retaining original seat numbers.
    # Compare total points first, then coins, then the documented lowest-seat tie-break to
    # produce one winner_seat.
    def final(self, agreed_scores=None):
        # Missing score reporters leave the ranking, but cannot change submitted scores.
        if agreed_scores is None:
            agreed_scores = {p: self.score(p) for p in self.live}
        scores = []
        for peer in sorted(self.live, key=lambda player: self.boards[player].seat):
            board = self.boards[peer]
            scores.append(dict(seat=board.seat, total=agreed_scores[peer]['total'], coins=board.coins))
        # Highest VP wins, then coins; our documented final tie-break is lowest seat.
        winner = max(scores, key=lambda s: (s['total'], s['coins'], -s['seat']))
        return dict(winner_seat=winner['seat'], final_scores=scores)

    # Verify every supplied score before changing the public log. Only after all supplied
    # reports match does this method append the reports in stable peer order and mark
    # scoring as recorded.
    def record_scores(self, reports, expected_scores=None):
        # Validate all reports before appending any of them to the shared public record.
        if ('scores',) in self.applied:
            raise ValueError('score reports already recorded')
        if expected_scores is None:
            expected_scores = {peer: self.score(peer) for peer in reports}
        for peer in sorted(reports):
            expected = expected_scores[peer]
            if any(reports[peer].get(k) != value for k,value in expected.items()):
                raise ValueError('score report mismatch')
        for peer in sorted(reports):
            self.log.append(dict(event='SCORE_REPORT',peer=peer,coins=self.boards[peer].coins,**expected_scores[peer]))
        self.applied.add(('scores',))

    def digest(self):
        # Equal hashes in demo results show that peers reconstructed identical public logs.
        return hashlib.sha256(canonical(self.log)).hexdigest()



# Compare a public payment with the private purchases accepted by this seller.
def validate_purchases(app, peer, announcement):
    # Only the seller can compare a private purchase with its public payment.
    payment = app.view.validate_action(peer, announcement['age'], announcement)
    announced = Counter()
    if payment is not None:
        for seller, resource, quantity in payment.buys:
            if seller == app.identity:
                announced[resource] += quantity
    if announced != app.bought.get(peer, Counter()):
        raise ValueError('ACTION_ANNOUNCE disagrees with accepted RESOURCE_BUY')


# Act as seller for valid queries/buys and buyer for incoming offers. Use the pre-turn
# snapshot for production and prices, track the latest offer, and prevent one buyer
# overusing flexible production.
def resource_receive(app, peer, kind, p):
    resource = p['resource']
    key = peer, resource
    if (kind != Kind.RESOURCE_OFFER
            and peer in app.inbox.get((Kind.ACTION_ANNOUNCE, app.age, app.turn), {})):
        app.error(peer, 'OUT_OF_PHASE', f'{kind.name} after ACTION_ANNOUNCE')
        return
    if kind == Kind.RESOURCE_QUERY:
        # Valid purchases cannot be refused, so offers are computed automatically.
        available = app.view.available(app.identity, resource)
        price = app.view.price(peer, app.identity, resource)
        app.sent_offers[key] = dict(qty_available=min(available, p['qty']), price_per_unit=price)
        app.mesh.send(peer, Kind.RESOURCE_OFFER, dict(resource=resource, **app.sent_offers[key]))
    elif kind == Kind.RESOURCE_OFFER:
        if key not in app.queried:
            app.error(peer, 'OUT_OF_PHASE', 'Unsolicited RESOURCE_OFFER')
            return
        if p['price_per_unit'] != app.view.price(app.identity, peer, resource) or p['qty_available'] > app.view.available(peer, resource):
            app.error(peer, 'MALFORMED_MESSAGE', 'Offer price / production disagrees with public tableau')
            return
        app.offers[key] = p
        app.event.set()
    else:
        # Match the latest offer, then validate all resources bought by this buyer.
        offer = app.sent_offers.get(key)
        if not offer or p['qty'] > offer['qty_available'] or p['coins'] != p['qty']*offer['price_per_unit']:
            app.error(peer, 'MALFORMED_MESSAGE', 'RESOURCE_BUY does not match latest offer')
            return
        needed = app.bought[peer].copy()
        needed[resource] += p['qty']
        if not app.view._can_cover(app.view.sources(app.identity, True), needed):
            app.error(peer, 'MALFORMED_MESSAGE', 'RESOURCE_BUY overcommits flexible production')
            return
        app.bought[peer] = needed
        # Do not credit coins here: apply_round reconstructs transfers once publicly.
        app.trace.event(f'TRADE accepted buyer={peer} resource={resource} qty={p["qty"]} coins={p["coins"]}')



# Send a query and wait for the matching offer. Retry once only when the timer
# expires without an offer. Two unanswered attempts produce a private incident;
# a reply contradicting public production produces a protocol error.
async def obtain_offer(app, seller, resource, qty):
    key = seller, resource
    app.queried.add(key)
    for attempt in range(2):
        if app.aborted:
            raise SessionEnded('Session aborted during resource negotiation')
        # The RFC requires the original query plus exactly one timeout retry.
        app.offers.pop(key, None)
        app.mesh.send(seller, Kind.RESOURCE_QUERY, dict(resource=resource, qty=qty))
        deadline = time.monotonic()+app.timers.resource_timeout
        while key not in app.offers and not app.aborted:
            app.event.clear()
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                break
            try:
                await asyncio.wait_for(app.event.wait(), remaining)
            except asyncio.TimeoutError:
                break
        # An abort wakes pending waits too. It provides no evidence of seller silence.
        if app.aborted:
            raise SessionEnded('Session aborted during resource negotiation')
        offer = app.offers.get(key)
        if offer:
            if offer['qty_available'] >= qty:
                return True
            # Affordability already established this seller's public capacity. An
            # explicit contradictory reply is a violation, not an elapsed timeout.
            app.error(seller, 'MALFORMED_MESSAGE', 'RESOURCE_OFFER cannot supply the publicly payable committed purchase')
            app.abort('Resource offer contradicts public production')
            raise SessionEnded('Invalid resource offer')
        app.trace.event(f'Resource offer timeout seller={seller} resource={resource} attempt={attempt+1}')
    network.report_resource_timeout(app, seller)
    return False



# Obtain all required offers before sending any purchase, avoiding partial spending
# for a failed build. A BUILD can recompute a plan excluding silent sellers; Wonder
# payments follow the documented deterministic fallback policy.
async def trade(app, age, name, wonder, payment):
    excluded = set()
    while payment and not app.aborted:
        # Request offers concurrently. Wait for all answers before spending any coins.
        queries = []
        for seller, resource, quantity in payment.buys:
            queries.append(obtain_offer(app, seller, resource, quantity))
        results = await asyncio.gather(*queries)
        if all(results):
            # Collect every needed offer BEFORE buying, avoiding partial failed builds.
            for seller, resource, qty in payment.buys:
                app.mesh.send(seller, Kind.RESOURCE_BUY,
                               dict(resource=resource, qty=qty, coins=qty*app.view.price(app.identity, seller, resource)))
            return payment
        if wonder:
            # Stage payloads cannot describe a different allocation. A stage
            # uses the publicly derivable plan or falls back; see decisions.
            return None
        for purchase, received in zip(payment.buys, results):
            if not received:
                excluded.add(purchase[0])
        # A BUILD may try the other eligible neighbor without changing its committed card.
        payment = app.view.payment(app.identity, age, name, wonder, excluded)
    return None



# Recover the selected card from each reveal and remove one copy from that hand.
# BUILD names its card on the wire. For a hidden action, try cards in the known
# hand until one matches the commitment. Keep the remainder for the hand pass.
def verify_revealed_hands(app, commits, reveals):
    selected = {}
    remaining = {}
    app.remainder_options = {}
    for peer, reveal in reveals.items():
        hands = [app.hands[peer]]
        previous = app.last_pass
        if (peer != app.identity and previous and previous.key == (app.age, app.turn-1)
                and peer in previous.ring):
            hands = list(previous.possible_hands(peer, app.live))
        for card in {name for hand in hands for name in hand}:
            if reveal['action'] == 'BUILD' and card != reveal['card_id']:
                continue
            if card_commit(card, reveal['action'], reveal['nonce']) == commits[peer]['commitment']:
                selected[peer] = card
                break
        if peer not in selected:
            app.error(peer, 'COMMITMENT_MISMATCH', 'CARD_REVEAL not bound to a card in the deterministically tracked hand')
            app.abort('Card commitment mismatch')
            raise SessionEnded('Card commitment mismatch')

        # A revealed BUILD must have been affordable on the board used for commitment.
        card = selected[peer]
        if reveal['action'] in {'BUILD', 'WONDER_STAGE'}:
            stage = reveal['action'] == 'WONDER_STAGE'
            if app.view.payment(peer, app.age, card, stage) is None:
                # A peer can commit before learning that a supplier left during
                # the previous pass. Check its choice against that public ring.
                former = copy.copy(app.view)
                if previous:
                    former.live = previous.live_at_resolution
                if former.live != app.view.live and former.payment(peer, app.age, card, stage) is not None:
                    app.timeout_actions.add((peer, ordinal(app.age, app.turn)))
                elif not stage:
                    app.error(peer, 'MALFORMED_MESSAGE', 'PROTOCOL_VIOLATION: BUILD was unaffordable before commitment')
                    app.abort('Unaffordable committed BUILD')
                    raise SessionEnded('Unaffordable committed BUILD')
        options = []
        for hand in hands:
            if card in hand:
                rest = list(hand)
                rest.remove(card)
                if rest not in options:
                    options.append(rest)
        remaining[peer] = options[0]
        app.remainder_options[peer] = options
    return selected, remaining


# Run one simultaneous turn using a frozen public snapshot: choose, commit, reveal,
# trade, announce, apply and pass. Check that public actions remain bound to the
# committed choice before updating any boards.
async def draft_turn(app):
    app.phase('DEALT')
    # Freeze public affordability/production before anyone applies this turn's builds.
    app.view = copy.deepcopy(app.game)
    app.offers.clear()
    app.sent_offers.clear()
    app.bought.clear()
    app.queried.clear()
    for peer, kind, payload, n in app.deferred:
        if n == ordinal(app.age, app.turn):
            # Recheck the sender, neighbor and reveal against the newly active turn.
            app.receive(peer, kind, payload)
    app.deferred.clear()
    app.hand = list(app.hands[app.identity])
    app.choice = None
    app.choice_event.clear()
    fields = dict(age=app.age, turn=app.turn)
    # 1. COMMIT: lock in one legal card/action without disclosing the selection yet.
    if app.skipped_choice != (app.age, app.turn):
        choice = await app.choose()
    if app.skipped_choice == (app.age, app.turn):
        # A slow local selection still needs a real action and a normal hand pass.
        choice = app.hand[0], 'DISCARD'
        app.trace.event('Selection timed out; committing a discard during the retry window')
    name, action = choice
    nonce = secrets.token_hex(32)
    app.emit(Kind.CARD_COMMIT, dict(**fields, commitment=card_commit(name, action, nonce)))
    for _ in range(2):
        commits = await app.barrier(Kind.CARD_COMMIT, app.timers.turn_timeout,
                                    app.age, app.turn, mode='turn')
        for p in list(app.live):
            if app.consensus.turn_barrier(p, p in commits):
                app.drop(p, 'TIMEOUT', 'missed two consecutive CARD_COMMIT collection windows')
        if app.aborted:
            raise SessionEnded('Turn quorum lost')
        if app.live <= commits.keys():
            break
    if app.last_pass:
        app.last_pass.check_senders(app)
    # A player may have left after another seat selected its card. Use the
    # surviving neighbors at this barrier for trade prices and stage payments.
    app.view.live = set(app.live)
    active = set(app.live)
    # 2. REVEAL: include card_id only for BUILD; tucked/discarded cards stay off wire.
    reveal = dict(**fields, action=action, nonce=nonce)
    if action == 'BUILD':
        reveal['card_id'] = name
    app.emit(Kind.CARD_REVEAL, reveal)
    reveals = await app.barrier(Kind.CARD_REVEAL, app.timers.turn_timeout, app.age, app.turn, mode='wait', expected=active)
    active &= app.live
    selected, remaining = verify_revealed_hands(app, commits, reveals)
    leftover = {}
    if app.turn == 6:
        # Set the last card aside unpaid. It grants no effect and is never passed.
        for peer, cards in remaining.items():
            leftover[peer] = cards.pop()
    if action in {'BUILD', 'WONDER_STAGE'}:
        # 3. RESOLVE: perform directed resource trades before claiming a public build.
        payment = app.view.payment(app.identity, app.age, name, action == 'WONDER_STAGE')
        payment = await trade(app, app.age, name, action == 'WONDER_STAGE', payment)
        if payment is None:
            # Failed private trades use the permitted discard fallback and timeout report.
            announcement = dict(**fields, action='DISCARD')
        elif action == 'BUILD':
            announcement = dict(**fields, action=action, card_id=name, cost_paid=app.view.public_payment(payment))
        else:
            announcement = dict(**fields, action=action, stage_index=app.game.boards[app.identity].stages+1)
    elif action == 'DISCARD':
        announcement = dict(**fields, action=action)
    # 4. ANNOUNCE: all peers collect the same public actions, then validate their binding.
    app.emit(Kind.ACTION_ANNOUNCE, announcement)
    announcements = await app.barrier(Kind.ACTION_ANNOUNCE, max(app.timers.turn_timeout, app.timers.resource_timeout*8),
                                       app.age, app.turn, mode='wait', expected=active)
    active &= app.live
    for p, a in announcements.items():
        revealed = reveals[p]
        try:
            validate_purchases(app, p, a)
        except (KeyError, ValueError) as e:
            app.error(p, 'MALFORMED_MESSAGE', str(e))
            app.abort('Public payment contradicts resource purchases')
        if a['action'] != revealed['action']:
            legitimate = (a['action'] == 'DISCARD' and revealed['action'] in {'BUILD', 'WONDER_STAGE'} and
                          (p, ordinal(app.age, app.turn)) in app.timeout_actions)
            if not legitimate:
                app.error(p, 'COMMITMENT_MISMATCH', 'Announcement changes committed action without a private timeout incident')
                app.abort('Unbound action change')
        if a['action'] == 'BUILD' and a['card_id'] != selected[p]:
            app.error(p, 'COMMITMENT_MISMATCH', 'Announced BUILD differs from reveal')
            app.abort('Unbound card change')
    if app.aborted:
        raise SessionEnded('Invalid action')
    try:
        # 5. APPLY: mutate public boards once, using the original simultaneous snapshot.
        app.game.apply_round(app.age, app.turn, announcements, selected, leftover, snapshot=app.view)
    except (KeyError, ValueError) as e:
        app.error(app.identity, 'MALFORMED_MESSAGE', f'Public round rejected: {e}')
        app.abort('Invalid public round transaction')
        raise SessionEnded('Invalid public round') from e
    await pass_hands(app, active, remaining)
    app.trace.event(f'Turn {app.age}/{app.turn} complete; coins={app.game.boards[app.identity].coins}')


# Retain this pass until the next one starts so a sender can reroute its own
# remainder even if it finished the turn before its old neighbor left.
class HandPass:
    def __init__(self, app, active, remaining):
        self.key = (app.age, app.turn)
        self.ring = [p for p in app.game.ring if p in active]
        if app.age in (1, 3):
            self.ring.reverse()
        self.remaining = remaining
        self.live_at_resolution = set(app.view.live)
        self.options = app.remainder_options
        self.target = None
        self.sent = None
        self.complete = False
        self.changed = asyncio.Event()

    def refresh(self, app):
        ring = [p for p in self.ring if p in app.live]
        if app.identity not in ring or len(ring) < 2:
            return
        index = ring.index(app.identity)
        source = ring[index-1]
        target = ring[(index+1) % len(ring)]
        if app.pass_sources.get(self.key) != source or target != self.target:
            app.pass_sources[self.key] = source
            self.changed.set()
        if target == self.target:
            return
        self.target = target
        age, turn = self.key
        if self.complete and (app.latest_turn.get(target, 0) > ordinal(age, turn)
                              or target in app.inbox[(Kind.AGE_END, age, 0)]):
            return  # The replacement already advanced with a received hand.
        payload = dict(age=age, turn=turn, cards=self.remaining[app.identity])
        self.sent = app.mesh.send(target, Kind.HAND_PASS, payload)
        if self.sent is not None:
            self.sent.add_done_callback(lambda _: self.changed.set())

    def remainders(self, source):
        if self.key[1] == 6:
            return [[]]
        return self.options.get(source, [self.remaining[source]])

    def possible_sources(self, recipient, live):
        # A departure can cross a completed pass elsewhere on the ring. The
        # recipient's next reveal narrows the old and replacement possibilities.
        index = self.ring.index(recipient)
        for distance in range(1, len(self.ring)+1):
            source = self.ring[index-distance]
            yield source
            if source in live:
                break

    def possible_hands(self, recipient, live):
        for source in self.possible_sources(recipient, live):
            yield from self.remainders(source)

    def check_senders(self, app):
        # Reconcile early replacement passes once the next public barrier has
        # allowed departure notices to arrive. Only the selected source can
        # satisfy the actual pass wait.
        eligible = set()
        if app.identity in self.ring:
            eligible.update(self.possible_sources(app.identity, app.live))
        received = app.inbox[Kind.HAND_PASS, *self.key]
        for peer in received.keys() - eligible:
            app.error(peer, 'MALFORMED_MESSAGE', 'HAND_PASS addressed to the wrong ring neighbor')
            del received[peer]


async def pass_hands(app, active, remaining):
    hand_pass = HandPass(app, active, remaining)
    app.last_pass = hand_pass
    actual = None
    while app.identity in active and len(active & app.live) > 1:
        if app.aborted:
            raise SessionEnded('Hand pass quorum lost')
        hand_pass.refresh(app)
        source = app.pass_sources[hand_pass.key]
        incoming = await app.barrier(Kind.HAND_PASS, app.timers.turn_timeout, app.age, app.turn,
                                     mode='stall', expected={source})
        if source not in app.live or source not in incoming:
            app.trace.event('HAND_PASS waiting for the current live neighbor')
            continue
        delivery = hand_pass.sent
        if delivery is not None and (not delivery.done() or not delivery.result()):
            if delivery.done():
                app.trace.event('HAND_PASS outbound channel permanently failed; waiting for consensus')
            hand_pass.changed.clear()
            await hand_pass.changed.wait()
            continue
        actual = incoming[source]['cards']
        if not any(Counter(actual) == Counter(cards) for cards in hand_pass.remainders(source)):
            app.error(source, 'MALFORMED_MESSAGE', 'HAND_PASS differs from committed selections and deterministic deal')
            app.abort('Invalid hand pass')
            raise SessionEnded('Invalid hand pass')
        break
    ring = [p for p in hand_pass.ring if p in app.live]
    for index, recipient in enumerate(ring):
        app.hands[recipient] = remaining[ring[index-1]]
    if actual is not None:
        app.hands[app.identity] = list(actual)
    hand_pass.complete = True



def legal_choices(app):
    # Show only payable builds/stages; discarding is always available for a held card.
    result = []
    # Stage affordability depends on the board, not the card tucked underneath it.
    can_build_stage = app.view.payment(app.identity, app.age, wonder=True) is not None
    for name in app.hand:
        if app.view.payment(app.identity, app.age, name) is not None:
            result.append((name, 'BUILD'))
        if can_build_stage:
            result.append((name, 'WONDER_STAGE'))
        result.append((name, 'DISCARD'))
    return result
