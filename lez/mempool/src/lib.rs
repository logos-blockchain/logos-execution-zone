use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap, HashMap, HashSet},
    hash::Hash,
    ops::Bound,
    time::{Duration, Instant},
};

/// Why [`MemPool::insert`] turned an item away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    /// The pool holds `max_size` items and none of them can be evicted.
    Full,
    /// It takes a slot another item holds: the first seen keeps it.
    Occupied,
    /// It does not outbid the item it would evict from a full pool.
    Underpriced,
    /// Its slots would order it both before and after another item, so neither could ever pop.
    Cycle,
}

/// Where a popped item stood, to [`MemPool::defer`] it back there.
#[derive(Debug, Clone, Copy)]
pub struct Ticket {
    arrival: i64,
    born: Instant,
}

/// Why a held item does not pop until [`MemPool::unpark`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parked {
    /// Given back from a block.
    GivenBack,
    /// Held back at pop, e.g. ahead of its nonce: its lanes are stuck behind it.
    Waiting,
    /// Popped and put back, e.g. as it did not fit a block.
    Deferred,
}

/// A held item and the lane slots it takes.
struct Entry<T, K, G, N> {
    item: T,
    priority: K,
    slots: Vec<(G, N)>,
    /// Whether `ready` currently holds it, so it is never enqueued twice.
    queued: bool,
    /// Not yet unparked: it holds its slots but does not pop.
    parked: Option<Parked>,
    born: Instant,
}

/// A bounded pool that pops the highest `priority` first, without ever
/// reordering a lane.
///
/// - `priority`: the bid of an item; higher pops first, ties go to the earlier arrival.
/// - `slots_of`: the lane slots an item takes (one per signer, at its `nonce`). A lane pops in slot
///   order: an item is ready only once it holds the first slot of every lane it is in. An item in
///   no lane is always ready.
/// - `outbids`: whether a bid may evict the lowest lane tail from a full pool, given
///   `bump_percent`.
///
/// This is Kahn's algorithm with a priority heap, kept across pops:
/// - items are the nodes of a DAG
/// - lanes are its edges.
///
/// A pop costs O(k·(k + log n)), `k` being the lanes of the popped item and `n` the ready items.
pub struct MemPool<T, K = (), G = (), N = ()> {
    max_size: usize,
    priority: fn(&T) -> K,
    slots_of: fn(&T) -> Vec<(G, N)>,
    outbids: fn(&K, &K, u64) -> bool,
    bump_percent: u64,
    /// Arrival numbers: counting up from 0 for inserted items, down from -1 for given back ones.
    next_arrival: i64,
    next_given_back: i64,
    items: HashMap<i64, Entry<T, K, G, N>>,
    /// Per lane, arrivals by slot; only the first is eligible.
    lanes: HashMap<G, BTreeMap<N, i64>>,
    /// Ready items: given back ones first, then the highest bid, earlier arrival breaks ties.
    ///
    /// An entry goes stale when an item takes a slot ahead of it, or is removed; [`Self::pop`]
    /// skips those.
    ready: BinaryHeap<(bool, K, Reverse<i64>)>,
    /// Given back items waiting for [`Self::unpark`].
    parked: Vec<i64>,
}

impl<T> MemPool<T> {
    /// A pool with no priorities nor lanes, simple arrival order (FIFO).
    #[must_use]
    pub fn new_fifo(max_size: usize) -> Self {
        Self::new(max_size, |_| (), |_| Vec::new(), |(), (), _| false, 0)
    }
}

impl<T, K: Ord + Clone, G: Hash + Eq + Clone, N: Ord + Clone> MemPool<T, K, G, N> {
    #[must_use]
    pub fn new(
        max_size: usize,
        priority: fn(&T) -> K,
        slots_of: fn(&T) -> Vec<(G, N)>,
        outbids: fn(&K, &K, u64) -> bool,
        bump_percent: u64,
    ) -> Self {
        Self {
            max_size,
            priority,
            slots_of,
            outbids,
            bump_percent,
            next_arrival: 0,
            next_given_back: -1,
            items: HashMap::new(),
            lanes: HashMap::new(),
            ready: BinaryHeap::new(),
            parked: Vec::new(),
        }
    }

    /// Returns the number of items the pool holds, parked ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns true if the mempool is empty, false otherwise.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The item holding slot `at` of `lane`.
    #[must_use]
    pub fn get(&self, lane: &G, at: &N) -> Option<&T> {
        let arrival = self.lanes.get(lane)?.get(at)?;
        self.items.get(arrival).map(|entry| &entry.item)
    }

    /// The slots of `lane` held from `from` on.
    #[must_use]
    pub fn lane_len(&self, lane: &G, from: &N) -> usize {
        self.lanes
            .get(lane)
            .map_or(0, |queue| queue.range(from..).count())
    }

    /// Adds an item at its slots, if no other item holds any of them. Into a full pool, it takes
    /// the place of a stuck lane tail, else of the lowest one it outbids, and returns that one.
    pub fn insert(&mut self, item: T) -> Result<Option<T>, Rejected> {
        let slots = (self.slots_of)(&item);
        if !self.holders(&slots).is_empty() {
            return Err(Rejected::Occupied);
        }
        let evicted = if self.len() >= self.max_size {
            let (victim, stuck) = self.eviction_candidate(&slots).ok_or(Rejected::Full)?;
            let outbid = stuck
                || self.items.get(&victim).is_some_and(|held| {
                    (self.outbids)(&(self.priority)(&item), &held.priority, self.bump_percent)
                });
            if !outbid {
                return Err(Rejected::Underpriced);
            }
            Some(victim)
        } else {
            None
        };
        if self.closes_cycle(&slots, &[]) {
            return Err(Rejected::Cycle);
        }
        let evicted = evicted.and_then(|victim| self.remove(victim));
        let arrival = self.next_arrival;
        self.next_arrival = arrival.saturating_add(1);
        self.add(arrival, item, slots, None, Instant::now());
        Ok(evicted)
    }

    /// Gives an item back past the size bound, replacing whatever holds its slots. It holds them
    /// but does not pop until [`Self::unpark`], then pops before anything inserted. Returns what
    /// it replaced, or the item itself if it would close a cycle.
    ///
    /// Given back items pop among themselves by priority, ties last in first out, so hand a batch
    /// back in reverse.
    pub fn give_back(&mut self, item: T) -> Result<Vec<T>, T> {
        let slots = (self.slots_of)(&item);
        let holders = self.holders(&slots);
        if self.closes_cycle(&slots, &holders) {
            return Err(item);
        }
        let replaced = holders
            .into_iter()
            .filter_map(|arrival| self.remove(arrival))
            .collect();
        let arrival = self.next_given_back;
        self.next_given_back = arrival.saturating_sub(1);
        self.add(
            arrival,
            item,
            slots,
            Some(Parked::GivenBack),
            Instant::now(),
        );
        self.parked.push(arrival);
        Ok(replaced)
    }

    /// Lets everything given back pop again.
    pub fn unpark(&mut self) {
        for arrival in std::mem::take(&mut self.parked) {
            if let Some(entry) = self.items.get_mut(&arrival) {
                entry.parked = None;
            }
            self.enqueue_if_ready(arrival);
        }
    }

    /// Lets every item held back at pop that no longer `wait`s pop again, e.g. once a block fills
    /// its nonce gap, so its lanes stop counting as stuck. Other parked items stay parked.
    pub fn recheck_waiting(&mut self, mut wait: impl FnMut(&T) -> bool) {
        let mut released = Vec::new();
        self.parked.retain(|arrival| {
            let Some(entry) = self.items.get_mut(arrival) else {
                return false;
            };
            if entry.parked != Some(Parked::Waiting) || wait(&entry.item) {
                return true;
            }
            entry.parked = None;
            released.push(*arrival);
            false
        });
        for arrival in released {
            self.enqueue_if_ready(arrival);
        }
    }

    /// Drops and returns every item held for `ttl` or longer, given back ones counting from when
    /// they were given back. O(n) per call.
    pub fn expire(&mut self, ttl: Duration) -> Vec<T> {
        let expired: Vec<i64> = self
            .items
            .iter()
            .filter(|(_, entry)| entry.born.elapsed() >= ttl)
            .map(|(&arrival, _)| arrival)
            .collect();
        expired
            .into_iter()
            .filter_map(|arrival| self.remove(arrival))
            .collect()
    }

    /// Drops and returns every item holding a slot below its lane's `floor`, e.g. a nonce a
    /// block already used. O(l·log n) per call, `l` being the lanes.
    pub fn prune(&mut self, mut floor: impl FnMut(&G) -> N) -> Vec<T> {
        let mut stale: Vec<i64> = self
            .lanes
            .iter()
            .flat_map(|(lane, queue)| queue.range(..floor(lane)).map(|(_, &arrival)| arrival))
            .collect();
        stale.sort_unstable();
        stale.dedup();
        stale
            .into_iter()
            .filter_map(|arrival| self.remove(arrival))
            .collect()
    }

    /// Pops the ready item that goes first.
    pub fn pop(&mut self) -> Option<T> {
        self.pop_unless(|_| false).map(|(item, _)| item)
    }

    /// Pops the ready item that goes first, with the ticket to [`Self::defer`] it by, parking in
    /// place those `wait` holds back. Unlike a pop and a give back, a parked item keeps its age.
    pub fn pop_unless(&mut self, mut wait: impl FnMut(&T) -> bool) -> Option<(T, Ticket)> {
        loop {
            let (_, _, Reverse(arrival)) = self.ready.pop()?;
            let ready = self.is_ready(arrival);
            let Some(entry) = self.items.get_mut(&arrival) else {
                continue;
            };
            entry.queued = false;
            if !ready {
                continue;
            }
            if wait(&entry.item) {
                entry.parked = Some(Parked::Waiting);
                self.parked.push(arrival);
                continue;
            }
            let born = entry.born;
            return self
                .remove(arrival)
                .map(|item| (item, Ticket { arrival, born }));
        }
    }

    /// Puts a popped item back where it stood, keeping its age, so it still pops by its bid, can be
    /// evicted and expires. A given back one loses its precedence: having missed a block, it
    /// competes like any other. It does not pop until [`Self::unpark`]. Returns it if its slots
    /// were taken since.
    pub fn defer(&mut self, item: T, Ticket { arrival, born }: Ticket) -> Result<(), T> {
        let slots = (self.slots_of)(&item);
        if self.items.contains_key(&arrival) || !self.holders(&slots).is_empty() {
            return Err(item);
        }
        let arrival = if arrival < 0 {
            let fresh = self.next_arrival;
            self.next_arrival = fresh.saturating_add(1);
            fresh
        } else {
            arrival
        };
        self.add(arrival, item, slots, Some(Parked::Deferred), born);
        self.parked.push(arrival);
        Ok(())
    }

    fn add(
        &mut self,
        arrival: i64,
        item: T,
        slots: Vec<(G, N)>,
        parked: Option<Parked>,
        born: Instant,
    ) {
        for (lane, at) in &slots {
            self.lanes
                .entry(lane.clone())
                .or_default()
                .insert(at.clone(), arrival);
        }
        let entry = Entry {
            priority: (self.priority)(&item),
            item,
            slots,
            queued: false,
            parked,
            born,
        };
        self.items.insert(arrival, entry);
        self.enqueue_if_ready(arrival);
    }

    fn remove(&mut self, arrival: i64) -> Option<T> {
        let entry = self.items.remove(&arrival)?;
        for (lane, at) in &entry.slots {
            if let Some(queue) = self.lanes.get_mut(lane) {
                queue.remove(at);
                if queue.is_empty() {
                    self.lanes.remove(lane);
                }
            }
        }

        // whatever now heads those lanes may have become ready
        for (lane, _) in &entry.slots {
            if let Some(head) = self.head(lane) {
                self.enqueue_if_ready(head);
            }
        }

        // drop stale entries once they outnumber live items, so `ready` stays bounded without pops;
        // `queued` keeps at most one entry per item
        if self.ready.len() > self.items.len().saturating_mul(2) {
            let items = &self.items;
            self.ready
                .retain(|(_, _, Reverse(queued))| items.contains_key(queued));
        }

        Some(entry.item)
    }

    fn head(&self, lane: &G) -> Option<i64> {
        self.lanes
            .get(lane)
            .and_then(BTreeMap::first_key_value)
            .map(|(_, &arrival)| arrival)
    }

    /// The items holding any of `slots`, each once.
    fn holders(&self, slots: &[(G, N)]) -> Vec<i64> {
        let mut holders: Vec<i64> = slots
            .iter()
            .filter_map(|(lane, at)| self.lanes.get(lane)?.get(at).copied())
            .collect();
        holders.sort_unstable();
        holders.dedup();
        holders
    }

    /// The inserted lane tail to evict, and whether it is stuck: removing it strands nothing.
    /// Stuck ones go first, those in a lane headed by an item held back at pop (one that cannot pop
    /// yet), so their bid is moot; then the lowest bid, latest arrival on ties. Given back items
    /// are spared, as is one ahead of `slots` in a lane they share, since evicting it would
    /// only leave a gap before them. O(n) per call.
    fn eviction_candidate(&self, slots: &[(G, N)]) -> Option<(i64, bool)> {
        let stuck = |entry: &Entry<T, K, G, N>| {
            entry.slots.iter().any(|(lane, _)| {
                self.head(lane).is_some_and(|head| {
                    self.items
                        .get(&head)
                        .is_some_and(|held| held.parked == Some(Parked::Waiting))
                })
            })
        };
        self.items
            .iter()
            .filter(|&(&arrival, entry)| {
                arrival >= 0
                    && !is_ahead(&entry.slots, slots)
                    && entry.slots.iter().all(|(lane, at)| {
                        self.lanes
                            .get(lane)
                            .and_then(BTreeMap::last_key_value)
                            .is_some_and(|(last, _)| last == at)
                    })
            })
            .map(|(&arrival, entry)| (arrival, stuck(entry), entry))
            .min_by_key(|&(arrival, stuck, entry)| (!stuck, &entry.priority, Reverse(arrival)))
            .map(|(arrival, stuck, _)| (arrival, stuck))
    }

    /// Whether an item at `slots`, once `replaced` are gone, would come after something that
    /// comes after it.
    ///
    /// Walks forward from the items behind it, looking for one ahead of it. An item in one lane
    /// cannot close a cycle, so only one in several lanes pays for the walk.
    fn closes_cycle(&self, slots: &[(G, N)], replaced: &[i64]) -> bool {
        if slots.len() < 2 {
            return false;
        }
        let next = |lane: &G, at: &N| {
            self.lanes
                .get(lane)?
                .range((Bound::Excluded(at), Bound::Unbounded))
                .map(|(_, &arrival)| arrival)
                .find(|arrival| !replaced.contains(arrival))
        };
        let mut behind: Vec<i64> = slots
            .iter()
            .filter_map(|(lane, at)| next(lane, at))
            .collect();
        let mut seen = HashSet::new();
        while let Some(arrival) = behind.pop() {
            if !seen.insert(arrival) {
                continue;
            }
            let Some(entry) = self.items.get(&arrival) else {
                continue;
            };
            if is_ahead(&entry.slots, slots) {
                return true;
            }
            behind.extend(entry.slots.iter().filter_map(|(lane, at)| next(lane, at)));
        }
        false
    }

    /// Whether the item is not parked and heads every lane it is in.
    fn is_ready(&self, arrival: i64) -> bool {
        self.items.get(&arrival).is_some_and(|entry| {
            entry.parked.is_none()
                && entry
                    .slots
                    .iter()
                    .all(|(lane, _)| self.head(lane) == Some(arrival))
        })
    }

    fn enqueue_if_ready(&mut self, arrival: i64) {
        if !self.is_ready(arrival) {
            return;
        }
        if let Some(entry) = self.items.get_mut(&arrival)
            && !std::mem::replace(&mut entry.queued, true)
        {
            self.ready
                .push((arrival < 0, entry.priority.clone(), Reverse(arrival)));
        }
    }
}

/// Whether `slots` come before `others` in a lane they share.
fn is_ahead<G: Eq, N: Ord>(slots: &[(G, N)], others: &[(G, N)]) -> bool {
    slots.iter().any(|(lane, at)| {
        others
            .iter()
            .any(|(other_lane, other_at)| lane == other_lane && at < other_at)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An item as `(priority, slots, tag)`.
    type Laned = (u32, Vec<(char, u32)>, &'static str);

    fn laned_pool(max_size: usize) -> MemPool<Laned, u32, char, u32> {
        MemPool::new(
            max_size,
            |&(priority, _, _)| priority,
            |(_, slots, _)| slots.clone(),
            |new, old, _| new > old,
            0,
        )
    }

    fn drain(pool: &mut MemPool<Laned, u32, char, u32>) -> Vec<&'static str> {
        std::iter::from_fn(|| pool.pop())
            .map(|(_, _, tag)| tag)
            .collect()
    }

    #[test]
    fn a_deferred_given_back_item_pops_by_its_bid() {
        let mut pool = laned_pool(3);

        pool.give_back((1, vec![('A', 0)], "orphan")).unwrap();
        pool.unpark();
        let (orphan, ticket) = pool.pop_unless(|_| false).unwrap();
        pool.insert((5, vec![('B', 0)], "b0")).unwrap();
        pool.defer(orphan, ticket).unwrap();
        pool.unpark();
        assert_eq!(drain(&mut pool), vec!["b0", "orphan"]);
    }

    #[test]
    fn a_deferred_given_back_item_can_be_evicted() {
        let mut pool = laned_pool(2);

        pool.give_back((1, vec![('A', 0)], "orphan")).unwrap();
        pool.unpark();
        let (orphan, ticket) = pool.pop_unless(|_| false).unwrap();
        pool.insert((5, vec![('B', 0)], "b0")).unwrap();
        pool.defer(orphan, ticket).unwrap();
        assert_eq!(
            pool.insert((9, vec![('C', 0)], "c0")),
            Ok(Some((1, vec![('A', 0)], "orphan")))
        );
    }

    #[test]
    fn mempool_new() {
        let mut pool = MemPool::<u64>::new_fifo(10);
        assert_eq!(pool.pop(), None);
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn insert_and_pop_in_arrival_order() {
        let mut pool = MemPool::new_fifo(10);

        pool.insert(1).unwrap();
        pool.insert(2).unwrap();
        pool.insert(3).unwrap();

        assert_eq!(pool.len(), 3);
        assert_eq!(pool.pop(), Some(1));
        assert_eq!(pool.pop(), Some(2));
        assert_eq!(pool.pop(), Some(3));
        assert_eq!(pool.pop(), None);
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn pops_highest_first_then_arrival_order() {
        let mut pool = laned_pool(10);

        // every item in its own lane
        pool.insert((1, vec![('b', 0)], "b")).unwrap();
        pool.insert((5, vec![('c', 0)], "c")).unwrap();
        pool.insert((1, vec![('d', 0)], "d")).unwrap();

        assert_eq!(drain(&mut pool), vec!["c", "b", "d"]);
    }

    #[test]
    fn never_reorders_a_lane_and_waits_on_every_lane() {
        let mut pool = laned_pool(10);

        // `p` is in no lane; alice's tipped `a1` waits behind `a0`; the
        // sponsored `s` is in both lanes and waits behind `a0` even though
        // bob's lane is free; `b1` waits behind `s`.
        pool.insert((0, vec![], "p")).unwrap();
        pool.insert((0, vec![('A', 0)], "a0")).unwrap();
        pool.insert((5, vec![('A', 1)], "a1")).unwrap();
        pool.insert((9, vec![('A', 2), ('B', 0)], "s")).unwrap();
        pool.insert((3, vec![('B', 1)], "b1")).unwrap();

        assert_eq!(drain(&mut pool), vec!["p", "a0", "a1", "s", "b1"]);
    }

    #[test]
    fn orders_a_lane_by_slot_not_arrival() {
        let mut pool = laned_pool(10);

        pool.insert((9, vec![('A', 1)], "a1")).unwrap();
        pool.insert((0, vec![('A', 0)], "a0")).unwrap();

        assert_eq!(drain(&mut pool), vec!["a0", "a1"]);
    }

    #[test]
    fn enqueues_an_item_once_however_many_lanes_report_it() {
        let mut pool = laned_pool(10);

        // `y` becomes the head of both lanes at once when `x` is picked
        pool.insert((1, vec![('A', 0), ('B', 0)], "x")).unwrap();
        pool.insert((2, vec![('A', 1), ('B', 1)], "y")).unwrap();
        pool.insert((3, vec![('A', 2)], "z")).unwrap();

        assert_eq!(drain(&mut pool), vec!["x", "y", "z"]);
    }

    #[test]
    fn orders_what_arrives_between_pops() {
        let mut pool = laned_pool(10);

        pool.insert((1, vec![], "low")).unwrap();
        pool.insert((2, vec![], "mid")).unwrap();
        assert_eq!(pool.pop().unwrap().2, "mid");

        pool.insert((9, vec![], "late")).unwrap();
        assert_eq!(drain(&mut pool), vec!["late", "low"]);
    }

    #[test]
    fn insert_fails_when_full() {
        let mut pool = MemPool::new_fifo(1);

        pool.insert(1).unwrap();
        // a FIFO bid never outbids, so nothing is evicted
        assert_eq!(pool.insert(2), Err(Rejected::Underpriced));

        // Popping frees capacity again.
        assert_eq!(pool.pop(), Some(1));
        pool.insert(2).unwrap();
        assert_eq!(pool.pop(), Some(2));
    }

    #[test]
    fn the_first_item_seen_keeps_its_slot() {
        let mut pool = laned_pool(10);

        pool.insert((1, vec![('A', 0)], "first")).unwrap();
        assert_eq!(
            pool.insert((9, vec![('A', 0), ('B', 0)], "later")),
            Err(Rejected::Occupied)
        );
        pool.insert((1, vec![('A', 1)], "next")).unwrap();

        assert_eq!(pool.get(&'A', &0).map(|item| item.2), Some("first"));
        assert_eq!(pool.lane_len(&'A', &0), 2);
        assert_eq!(pool.lane_len(&'A', &1), 1);
        assert_eq!(drain(&mut pool), vec!["first", "next"]);
    }

    #[test]
    fn a_full_pool_evicts_the_lowest_lane_tail_it_is_outbid_by() {
        let mut pool = laned_pool(3);

        // `a0` is no tail, so `b0` is the lowest one
        pool.insert((1, vec![('A', 0)], "a0")).unwrap();
        pool.insert((5, vec![('A', 1)], "a1")).unwrap();
        pool.insert((2, vec![('B', 0)], "b0")).unwrap();
        assert_eq!(
            pool.insert((3, vec![('C', 0)], "c")),
            Ok(Some((2, vec![('B', 0)], "b0")))
        );
        // now `c` is the lowest tail, and it is not outbid
        assert_eq!(
            pool.insert((0, vec![('D', 0)], "d")),
            Err(Rejected::Underpriced)
        );

        assert_eq!(drain(&mut pool), vec!["c", "a0", "a1"]);
    }

    #[test]
    fn removing_without_popping_keeps_the_ready_heap_bounded() {
        let mut pool = laned_pool(10);

        for nonce in 0..1_000 {
            pool.insert((1, vec![('A', nonce)], "a")).unwrap();
            assert_eq!(pool.prune(|_| nonce + 1).len(), 1);
        }
        assert!(pool.is_empty());
        assert!(pool.ready.len() <= 1, "{} stale entries", pool.ready.len());
    }

    #[test]
    fn prunes_every_item_holding_a_slot_below_its_lane_floor() {
        let mut pool = laned_pool(10);

        pool.insert((1, vec![('A', 0)], "a0")).unwrap();
        pool.insert((1, vec![('A', 1)], "a1")).unwrap();
        pool.insert((1, vec![('A', 2), ('B', 0)], "ab")).unwrap();
        pool.insert((1, vec![('B', 1)], "b1")).unwrap();
        pool.give_back((1, vec![('C', 0)], "c0")).unwrap();

        // `ab` goes for its slot in `A`, though `B` keeps it above the floor
        let floor = |lane: &char| if *lane == 'B' { 0 } else { 3 };
        let mut pruned: Vec<_> = pool
            .prune(floor)
            .into_iter()
            .map(|(_, _, tag)| tag)
            .collect();
        pruned.sort_unstable();
        assert_eq!(pruned, vec!["a0", "a1", "ab", "c0"]);
        assert!(pool.prune(floor).is_empty());

        pool.unpark();
        assert_eq!(drain(&mut pool), vec!["b1"]);
    }

    #[test]
    fn expires_what_was_held_for_the_ttl() {
        let mut pool = laned_pool(10);

        pool.insert((1, vec![('A', 0)], "a0")).unwrap();
        pool.give_back((1, vec![('B', 0)], "b0")).unwrap();
        assert!(pool.expire(Duration::from_secs(60)).is_empty());
        assert_eq!(pool.len(), 2);

        let mut expired: Vec<_> = pool
            .expire(Duration::ZERO)
            .into_iter()
            .map(|(_, _, tag)| tag)
            .collect();
        expired.sort_unstable();
        assert_eq!(expired, vec!["a0", "b0"]);
        assert!(pool.is_empty());
        assert!(pool.lanes.is_empty());
        pool.unpark();
        assert_eq!(pool.pop(), None);
    }

    #[test]
    fn an_item_held_back_at_pop_parks_in_place_holding_its_lanes() {
        let mut pool = laned_pool(10);

        pool.insert((5, vec![('A', 0)], "wait")).unwrap();
        pool.insert((1, vec![('B', 0)], "go")).unwrap();
        pool.insert((0, vec![('A', 1)], "behind")).unwrap();

        assert_eq!(
            pool.pop_unless(|&(_, _, tag)| tag == "wait")
                .map(|((_, _, tag), _)| tag),
            Some("go")
        );
        assert_eq!(pool.pop(), None);
        assert_eq!(pool.len(), 2);

        pool.unpark();
        assert_eq!(drain(&mut pool), vec!["wait", "behind"]);
    }

    #[test]
    fn a_full_pool_evicts_a_lane_stuck_behind_a_parked_head_first() {
        let mut pool = laned_pool(3);

        // `a0` is held back at pop, so `a1`, the richest tail, is stuck behind it
        pool.insert((5, vec![('A', 0)], "a0")).unwrap();
        pool.insert((9, vec![('A', 1)], "a1")).unwrap();
        pool.insert((1, vec![('B', 0)], "b0")).unwrap();
        assert_eq!(
            pool.pop_unless(|&(_, _, tag)| tag == "a0")
                .map(|((_, _, tag), _)| tag),
            Some("b0")
        );
        pool.insert((1, vec![('B', 1)], "b1")).unwrap();

        // it goes before the cheaper `b1`, without being outbid
        pool.insert((6, vec![('C', 0)], "c")).unwrap();
        assert_eq!(pool.get(&'A', &1), None, "the stuck tail goes first");
        pool.unpark();
        assert_eq!(drain(&mut pool), vec!["c", "a0", "b1"]);
    }

    #[test]
    fn a_filled_gap_stops_its_lane_counting_as_stuck() {
        let mut pool = laned_pool(3);

        // `a1` waits on a gap while `b0` pops
        pool.insert((9, vec![('A', 1)], "a1")).unwrap();
        pool.insert((5, vec![('B', 0)], "b0")).unwrap();
        pool.insert((5, vec![('C', 0)], "c0")).unwrap();
        assert_eq!(
            pool.pop_unless(|&(_, _, tag)| tag == "a1")
                .map(|((_, _, tag), _)| tag),
            Some("b0")
        );
        pool.insert((5, vec![('B', 1)], "b1")).unwrap();

        // a still-open gap keeps it stuck, a filled one releases it to be outbid like any other
        pool.recheck_waiting(|_| true);
        pool.recheck_waiting(|&(_, _, tag)| tag != "a1");
        assert_eq!(
            pool.insert((0, vec![('D', 0)], "d")).err(),
            Some(Rejected::Underpriced)
        );
        assert_eq!(drain(&mut pool), vec!["a1", "c0", "b1"]);
    }

    #[test]
    fn a_deferred_item_keeps_its_place_and_age() {
        let mut pool = laned_pool(3);

        pool.insert((1, vec![('A', 0)], "a0")).unwrap();
        pool.insert((9, vec![('A', 1)], "a1")).unwrap();
        pool.insert((5, vec![('B', 0)], "b0")).unwrap();
        let (b0, ticket) = pool.pop_unless(|_| false).unwrap();
        assert_eq!(b0.2, "b0");
        pool.defer(b0, ticket).unwrap();
        assert_eq!(
            pool.pop(),
            Some((1, vec![('A', 0)], "a0")),
            "deferred items do not pop"
        );
        pool.insert((0, vec![('A', 0)], "a0")).unwrap();

        // it does not strand `a1`, so `a1` is no stuck tail; and it is evicted like any other
        assert_eq!(
            pool.insert((2, vec![('C', 0)], "c")),
            Err(Rejected::Underpriced)
        );
        assert_eq!(
            pool.insert((6, vec![('C', 0)], "c")),
            Ok(Some((5, vec![('B', 0)], "b0")))
        );

        // and once unparked it pops by its bid, not ahead of everything
        let (c, c_ticket) = pool.pop_unless(|_| false).unwrap();
        pool.defer(c, c_ticket).unwrap();
        pool.unpark();
        assert_eq!(drain(&mut pool), vec!["c", "a0", "a1"]);
    }

    #[test]
    fn a_deferred_item_expires_by_its_first_arrival() {
        let mut pool = laned_pool(10);

        pool.insert((1, vec![('A', 0)], "a0")).unwrap();
        let (item, ticket) = pool.pop_unless(|_| false).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        pool.defer(item, ticket).unwrap();
        assert_eq!(pool.expire(Duration::from_millis(10)).len(), 1);
    }

    #[test]
    fn rejects_an_item_that_would_close_a_cycle() {
        let mut pool = laned_pool(10);

        pool.insert((0, vec![('A', 2), ('B', 1)], "y")).unwrap();
        // ahead of `y` in `A`, behind it in `B`
        assert_eq!(
            pool.insert((0, vec![('A', 1), ('B', 2)], "x")),
            Err(Rejected::Cycle)
        );
        // through a third item: behind `y` in `A`, ahead of `z` in `C`, which is ahead of `y`
        pool.insert((0, vec![('B', 0), ('C', 1)], "z")).unwrap();
        assert_eq!(
            pool.insert((0, vec![('A', 3), ('C', 0)], "w")),
            Err(Rejected::Cycle)
        );
        pool.insert((0, vec![('A', 3), ('C', 2)], "v")).unwrap();

        assert_eq!(drain(&mut pool), vec!["z", "y", "v"]);
    }

    #[test]
    fn a_given_back_item_replaces_what_holds_its_slots() {
        let mut pool = laned_pool(10);

        pool.insert((9, vec![('A', 0)], "resubmitted")).unwrap();
        let replaced = pool.give_back((1, vec![('A', 0)], "orphan")).unwrap();
        assert_eq!(replaced.len(), 1);
        pool.unpark();

        assert_eq!(drain(&mut pool), vec!["orphan"]);
    }

    #[test]
    fn given_back_items_wait_for_unpark_then_pop_first_in_reverse() {
        let mut pool = MemPool::new_fifo(2);

        pool.insert(1).unwrap();
        pool.insert(2).unwrap();
        // past the bound
        pool.give_back(10).unwrap();
        pool.give_back(20).unwrap();
        assert_eq!(pool.len(), 4);

        assert_eq!(pool.pop(), Some(1), "parked items do not pop");
        pool.unpark();
        assert_eq!(pool.pop(), Some(20));
        assert_eq!(pool.pop(), Some(10));
        assert_eq!(pool.pop(), Some(2));
        assert_eq!(pool.pop(), None);
    }

    #[test]
    fn a_parked_item_holds_its_lanes() {
        let mut pool = laned_pool(10);

        pool.insert((0, vec![('A', 0)], "a0")).unwrap();
        pool.insert((5, vec![('A', 1)], "a1")).unwrap();
        pool.insert((0, vec![('B', 0)], "b0")).unwrap();

        // popping `a0` made `a1` ready; giving `a0` back must block it again
        let a0 = pool.pop().unwrap();
        assert_eq!(a0.2, "a0");
        pool.give_back(a0).unwrap();
        assert_eq!(drain(&mut pool), vec!["b0"]);

        pool.unpark();
        assert_eq!(drain(&mut pool), vec!["a0", "a1"]);
        assert!(pool.lanes.is_empty(), "drained lanes are dropped");
    }

    #[test]
    fn a_batch_given_back_in_reverse_keeps_its_order() {
        let mut pool = laned_pool(10);

        pool.insert((0, vec![('A', 0)], "a0")).unwrap();
        pool.insert((5, vec![('A', 1)], "a1")).unwrap();
        pool.insert((9, vec![('H', 0)], "h")).unwrap();
        pool.insert((1, vec![('A', 2)], "a2")).unwrap();

        let taken: Vec<_> = std::iter::from_fn(|| pool.pop()).take(3).collect();
        assert_eq!(
            taken.iter().map(|(_, _, tag)| *tag).collect::<Vec<_>>(),
            vec!["h", "a0", "a1"]
        );
        for item in taken.into_iter().rev() {
            pool.give_back(item).unwrap();
        }
        pool.unpark();

        assert_eq!(drain(&mut pool), vec!["h", "a0", "a1", "a2"]);
    }
}
