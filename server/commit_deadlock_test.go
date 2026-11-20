package server_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"

	"github.com/Mic92/niks3/server/pg"
)

// Concurrent commits of closures that share objects must not deadlock.
func TestConcurrentCommitsSharingObjectsDoNotDeadlock(t *testing.T) {
	t.Parallel()

	service := createTestService(t)
	defer service.Close()

	ctx := t.Context()
	q := pg.New(service.Pool)

	const (
		sharedObjects = 3000
		closures      = 4
	)

	keys := make([]string, sharedObjects)
	for i := range keys {
		keys[i] = fmt.Sprintf("nar/%052d.nar.zst", i)
	}

	ids := make([]int64, 0, closures)

	for i := range closures {
		hash := strings.Repeat(string(rune('a'+i)), 32)

		pc, err := q.InsertPendingClosure(ctx, hash+".narinfo")
		ok(t, err)

		// A different heap order per closure.
		rows := make([]pg.InsertPendingObjectsParams, 0, sharedObjects+1)
		rows = append(rows, pg.InsertPendingObjectsParams{PendingClosureID: pc.ID, Key: hash + ".narinfo", Refs: keys})

		for _, j := range rand.Perm(sharedObjects) { //nolint:gosec // shuffling test data
			rows = append(rows, pg.InsertPendingObjectsParams{PendingClosureID: pc.ID, Key: keys[j], Refs: []string{}})
		}

		_, err = q.InsertPendingObjects(ctx, rows)
		ok(t, err)

		ids = append(ids, pc.ID)
	}

	var wg sync.WaitGroup

	errs := make(chan error, closures)

	for _, id := range ids {
		wg.Go(func() { errs <- commitErr(q.CommitPendingClosure(ctx, id)) })
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Errorf("concurrent commit failed: %v", err)
		}
	}
}

// A verifying push that tombstones objects S3 lost must not deadlock with a
// commit of the same objects, which locks them in byte order. Rows lie in
// the table in another order.
func TestLostMarksAndCommitsDoNotDeadlock(t *testing.T) {
	t.Parallel()

	service := createTestService(t)
	defer service.Close()

	ctx := t.Context()
	q := pg.New(service.Pool)

	const (
		lostObjects = 3000
		pushes      = 4
	)

	keys := make([]string, lostObjects)
	for i, j := range rand.Perm(lostObjects) { //nolint:gosec // shuffling test data
		keys[i] = fmt.Sprintf("nar/%052d.nar.zst", j)
	}

	_, err := service.Pool.Exec(ctx, `INSERT INTO objects (key, refs) SELECT unnest($1::varchar []), '{}'`, keys)
	ok(t, err)

	lost := make([]map[string]string, 0, lostObjects)
	for _, j := range rand.Perm(lostObjects) { //nolint:gosec // shuffling test data
		lost = append(lost, map[string]string{"key": keys[j]})
	}

	encoded, err := json.Marshal(lost)
	ok(t, err)

	ids := make([]int64, 0, pushes)

	for i := range pushes {
		pc, err := q.InsertPendingClosure(ctx, strings.Repeat(string(rune('a'+i)), 32)+".narinfo")
		ok(t, err)

		rows := make([]pg.InsertPendingObjectsParams, 0, lostObjects)
		for _, key := range keys {
			rows = append(rows, pg.InsertPendingObjectsParams{PendingClosureID: pc.ID, Key: key, Refs: []string{}})
		}

		_, err = q.InsertPendingObjects(ctx, rows)
		ok(t, err)

		ids = append(ids, pc.ID)
	}

	var wg sync.WaitGroup

	errs := make(chan error, 2*pushes)

	for _, id := range ids {
		wg.Go(func() { errs <- q.MarkLostObjects(ctx, encoded) })
		wg.Go(func() { errs <- commitErr(q.CommitPendingClosure(ctx, id)) })
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Errorf("tombstoning next to commits failed: %v", err)
		}
	}
}
