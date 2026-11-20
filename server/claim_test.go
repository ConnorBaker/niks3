package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Mic92/niks3/api"
	"github.com/Mic92/niks3/server"
	"github.com/Mic92/niks3/server/pg"
	"github.com/Mic92/niks3/server/signing"
	"github.com/minio/minio-go/v7"
)

// A build is one worker's result for a derivation: the same narinfo keys as
// any other build of it, with NARs of its own.
type build struct {
	outputs []string // store path hashes
	nars    []string
}

func newBuild(drv, worker int, outputs int) build {
	var bld build

	for out := range outputs {
		bld.outputs = append(bld.outputs, fmt.Sprintf("%030d%02d", drv, out))
		bld.nars = append(bld.nars, fmt.Sprintf("nar/%048d%02d%02d.nar.zst", drv, worker, out))
	}

	return bld
}

func (bld build) keys() []string {
	keys := make([]string, 0, len(bld.outputs))
	for _, hash := range bld.outputs {
		keys = append(keys, hash+".narinfo")
	}

	return keys
}

func (bld build) push(t *testing.T, service *server.Service) string {
	t.Helper()

	objects := make([]map[string]any, 0, 2*len(bld.outputs))
	for out, hash := range bld.outputs {
		objects = append(objects,
			map[string]any{"key": hash + ".narinfo", "type": "narinfo", "refs": []string{bld.nars[out]}},
			map[string]any{"key": bld.nars[out], "type": "nar", "refs": []string{}})
	}

	return createPush(t, service, bld.keys(), objects).ID
}

// sign returns the NAR each narinfo key is or is to be published with.
func (bld build) sign(t *testing.T, service *server.Service, id string) map[string]string {
	t.Helper()

	return bld.signAs(t, service, id, true)
}

func (bld build) signAs(t *testing.T, service *server.Service, id string, claim bool) map[string]string {
	t.Helper()

	narinfos := map[string]any{}
	for out, hash := range bld.outputs {
		narinfos[hash+".narinfo"] = map[string]any{
			"store_path":  "/nix/store/" + hash + "-test",
			"url":         bld.nars[out],
			"compression": "zstd",
			"nar_hash":    "sha256:" + strings.Repeat("0", 52),
			"nar_size":    1000,
			"references":  []string{},
		}
	}

	body, err := json.Marshal(map[string]any{"narinfos": narinfos, "claim": claim})
	ok(t, err)

	rr := testRequest(t, &TestRequest{
		method:     "POST",
		path:       "/api/pushes/" + id + "/sign",
		body:       body,
		handler:    service.SignNarinfosHandler,
		pathValues: map[string]string{"id": id},
	})

	var signed struct {
		Claimed   map[string]server.NarinfoMetadata `json:"claimed"`
		Published map[string]string                 `json:"published"`
	}

	ok(t, json.Unmarshal(rr.Body.Bytes(), &signed))

	published := map[string]string{}
	for out, hash := range bld.outputs {
		published[hash+".narinfo"] = bld.nars[out]
	}

	for key, narinfo := range signed.Claimed {
		if len(narinfo.Signatures) != 1 {
			t.Errorf("claimed narinfo %s has signatures %v, want one", key, narinfo.Signatures)
		}

		published[key] = narinfo.URL
	}

	maps.Copy(published, signed.Published)

	return published
}

func claimService(t *testing.T) *server.Service {
	t.Helper()

	service := createTestService(t)

	key, err := signing.ParseKey(testSigningSecret)
	ok(t, err)

	service.SigningKeys = []signing.Signer{key}

	return service
}

func collectGarbage(t *testing.T, service *server.Service) {
	t.Helper()

	testRequest(t, &TestRequest{
		method:  "DELETE",
		path:    "/api/closures?older-than=1000h&failed-uploads-older-than=0s&force=true",
		handler: service.CleanupClosuresOlder,
	})

	if status := waitForGC(t, service); status.State != api.GCTaskStateSucceeded {
		t.Fatalf("garbage collection ended as %s", status.State)
	}
}

// Two workers built the same derivation with different results. The cache
// publishes the first one, and the second push ends up referring to it.
func TestClaim_SecondBuildPublishesTheFirst(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	first, second := newBuild(1, 1, 2), newBuild(1, 2, 2)
	firstID, secondID := first.push(t, service), second.push(t, service)

	won := first.sign(t, service, firstID)
	for out, key := range first.keys() {
		if won[key] != first.nars[out] {
			t.Fatalf("first build was told to publish %v", won)
		}
	}

	lost := second.sign(t, service, secondID)
	for out, key := range first.keys() {
		if lost[key] != first.nars[out] {
			t.Fatalf("second build was told to publish %v, want the first build's %v", lost, first.nars)
		}
	}

	// A client from before claims would not know what to do with one.
	former := newBuild(1, 3, 2)
	if told := former.signAs(t, service, former.push(t, service), false); told[former.keys()[0]] != former.nars[0] {
		t.Fatalf("a client that did not ask to claim was told to publish %v", told)
	}

	again := first.sign(t, service, firstID)
	if again[first.keys()[0]] != first.nars[0] {
		t.Fatalf("repeated sign of the first build was told to publish %v", again)
	}

	// The first push never commits. Its NARs must outlive it.
	completePush(t, service, secondID)
	collectGarbage(t, service)

	for _, nar := range first.nars {
		if n := countRows(t, service, `SELECT count(*) FROM objects WHERE key = $1 AND deleted_at IS NULL`, nar); n != 1 {
			t.Errorf("published NAR %s was collected", nar)
		}
	}

	for _, nar := range second.nars {
		if n := countRows(t, service, `SELECT count(*) FROM objects WHERE key = $1`, nar); n != 0 {
			t.Errorf("NAR %s of the losing build was kept", nar)
		}
	}
}

// Whatever the order, all workers publish the outputs of one build.
func TestClaim_RacingBuildsAgree(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	const workers = 8

	for drv := range 10 {
		var (
			wg        sync.WaitGroup
			published [workers]map[string]string
		)

		for wrk := range workers {
			bld := newBuild(drv, wrk, 3)
			id := bld.push(t, service)

			wg.Go(func() { published[wrk] = bld.sign(t, service, id) })
		}

		wg.Wait()

		from := -1

		for wrk := range workers {
			if published[wrk][newBuild(drv, wrk, 3).keys()[0]] == newBuild(drv, wrk, 3).nars[0] {
				from = wrk
			}
		}

		if from < 0 {
			t.Fatalf("drv %d: nobody won: %v", drv, published)
		}

		want := newBuild(drv, from, 3)
		for wrk := range workers {
			for out, key := range want.keys() {
				if published[wrk][key] != want.nars[out] {
					t.Fatalf("drv %d: worker %d publishes %v, worker %d won with %v", drv, wrk, published[wrk], from, want.nars)
				}
			}
		}
	}
}

// A build whose push died is collected. The next build takes its place, and
// the narinfo the dead build had published is gone before that.
func TestClaim_CollectedBuildIsReplaced(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	ctx := t.Context()

	dead, next := newBuild(1, 1, 2), newBuild(1, 2, 2)

	dead.sign(t, service, dead.push(t, service))

	stale := dead.keys()[0]
	_, err := service.MinioClient.PutObject(ctx, service.Bucket, stale,
		bytes.NewReader([]byte("dead")), 4, minio.PutObjectOptions{})
	ok(t, err)

	// Marks the dead build's objects. They stay in the bucket for now.
	testRequest(t, &TestRequest{
		method:  "DELETE",
		path:    "/api/pending_closures?older-than=0s",
		handler: service.CleanupPendingClosuresHandler,
	})

	published := next.sign(t, service, next.push(t, service))
	for out, key := range next.keys() {
		if published[key] != next.nars[out] {
			t.Fatalf("next build was told to publish %v, but that build is collected", published)
		}
	}

	_, err = service.MinioClient.StatObject(ctx, service.Bucket, stale, minio.StatObjectOptions{})
	if err == nil || minio.ToErrorResponse(err).Code != minio.NoSuchKey {
		t.Fatalf("narinfo of the collected build is still served (err=%v)", err)
	}
}

// Once a push commits, the committed objects say which build the cache
// serves and the claim is gone. A push that signs later publishes nothing.
func TestClaim_CommittedBuildIsPublished(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	first, second := newBuild(1, 1, 2), newBuild(1, 2, 2)
	firstID, secondID := first.push(t, service), second.push(t, service)

	first.sign(t, service, firstID)
	completePush(t, service, firstID)

	if n := countRows(t, service, `SELECT count(*) FROM publish_claims`); n != 0 {
		t.Fatalf("%d claims left after the commit", n)
	}

	told := second.sign(t, service, secondID)
	for out, key := range first.keys() {
		if told[key] != first.nars[out] {
			t.Fatalf("second build was told %v is published, want the first build's %v", told, first.nars)
		}
	}

	if n := countRows(t, service, `SELECT count(*) FROM publish_claims`); n != 0 {
		t.Fatalf("%d claims on committed narinfos", n)
	}

	completePush(t, service, secondID)

	for out, key := range first.keys() {
		if n := countRows(t, service, `SELECT count(*) FROM objects WHERE key = $1 AND refs = $2`, key, first.nars[out:out+1]); n != 1 {
			t.Errorf("narinfo %s no longer refers to the first build's NAR alone", key)
		}
	}
}

// GC marked a committed build, and its narinfo is still in the bucket. A new
// build of the path wins, and the old narinfo is gone before it is told so.
func TestClaim_MarkedBuildIsDeletedFirst(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	ctx := t.Context()

	old, next := newBuild(1, 1, 2), newBuild(1, 2, 2)

	oldID := old.push(t, service)
	old.sign(t, service, oldID)

	for _, key := range old.keys() {
		_, err := service.MinioClient.PutObject(ctx, service.Bucket, key,
			bytes.NewReader([]byte("old")), 3, minio.PutObjectOptions{})
		ok(t, err)
	}

	completePush(t, service, oldID)

	_, err := service.Pool.Exec(ctx, `UPDATE objects SET deleted_at = timezone('UTC', now()), first_deleted_at = timezone('UTC', now())`)
	ok(t, err)

	told := next.sign(t, service, next.push(t, service))
	for out, key := range next.keys() {
		if told[key] != next.nars[out] {
			t.Fatalf("next build was told to publish %v", told)
		}

		_, err := service.MinioClient.StatObject(ctx, service.Bucket, key, minio.StatObjectOptions{})
		if err == nil || minio.ToErrorResponse(err).Code != minio.NoSuchKey {
			t.Fatalf("narinfo %s of the marked build is still served (err=%v)", key, err)
		}
	}
}

// A push that the cleanup removed cannot claim.
func TestClaim_RemovedPushClaimsNothing(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	bld := newBuild(1, 1, 1)

	_, err := pg.New(service.Pool).ClaimNarinfos(t.Context(), pg.ClaimNarinfosParams{
		PushID: 4711, Keys: bld.keys(), NarKeys: bld.nars, Narinfos: [][]byte{[]byte("{}")},
	})
	if err == nil || !strings.Contains(err.Error(), "Push does not exist") {
		t.Fatalf("claim of a removed push: err=%v", err)
	}
}

// A claim is deleted with its narinfo.
func TestClaim_CollectedWithItsObjects(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	bld := newBuild(1, 1, 1)
	bld.sign(t, service, bld.push(t, service))

	collectGarbage(t, service)

	if n := countRows(t, service, `SELECT count(*) FROM publish_claims`); n != 0 {
		t.Fatalf("%d claims left after their objects were collected", n)
	}
}

// verifyingPush creates a push of bld that asks the server to check S3.
func verifyingPush(t *testing.T, service *server.Service, bld build) server.PendingClosureResponse {
	t.Helper()

	objects := make([]map[string]any, 0, 2*len(bld.outputs))
	for out, key := range bld.keys() {
		objects = append(objects,
			map[string]any{"key": key, "type": "narinfo", "refs": []string{bld.nars[out]}},
			map[string]any{"key": bld.nars[out], "type": "nar", "refs": []string{}})
	}

	body, err := json.Marshal(map[string]any{"roots": bld.keys(), "verify_s3": true, "objects": objects})
	ok(t, err)

	rr := testRequest(t, &TestRequest{method: "POST", path: "/api/pushes", body: body, handler: service.CreatePushHandler})

	var resp server.PendingClosureResponse

	ok(t, json.Unmarshal(rr.Body.Bytes(), &resp))

	return resp
}

// putObject puts a file under key into the bucket, as an upload would.
func putObject(t *testing.T, service *server.Service, key string) {
	t.Helper()

	_, err := service.MinioClient.PutObject(t.Context(), service.Bucket, key,
		bytes.NewReader([]byte("x")), 1, minio.PutObjectOptions{})
	ok(t, err)
}

// commit pushes, signs and commits bld.
func (bld build) commit(t *testing.T, service *server.Service) {
	t.Helper()

	id := bld.push(t, service)
	bld.sign(t, service, id)
	completePush(t, service, id)
}

// S3 lost the NAR of a committed build. A verifying push of another build
// is told to upload the narinfo again, so it publishes its own build, and
// the narinfo row then refers to the NAR the narinfo file names.
func TestClaim_LostBuildIsReplaced(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	lost, next := newBuild(1, 1, 1), newBuild(1, 2, 1)
	key := lost.keys()[0]

	lost.commit(t, service)
	putObject(t, service, key)

	resp := verifyingPush(t, service, next)

	if _, pending := resp.PendingObjects[key]; !pending {
		t.Fatalf("narinfo %s is not to be uploaded again: %v", key, resp.PendingObjects)
	}

	if told := next.sign(t, service, resp.ID); told[key] != next.nars[0] {
		t.Fatalf("next build was told to publish %s, but S3 lost that NAR", told[key])
	}

	completePush(t, service, resp.ID)

	if n := countRows(t, service, `SELECT count(*) FROM objects WHERE key = $1 AND refs = $2`, key, next.nars); n != 1 {
		t.Errorf("narinfo %s does not refer to the NAR it was uploaded with alone", key)
	}
}

// As above, with each upload registered before the push completes, as the
// client does.
func TestClaim_RegisteredLostBuildIsReplaced(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	lost, next := newBuild(1, 1, 1), newBuild(1, 2, 1)
	key := lost.keys()[0]

	lost.commit(t, service)
	putObject(t, service, key)

	resp := verifyingPush(t, service, next)
	if told := next.sign(t, service, resp.ID); told[key] != next.nars[0] {
		t.Fatalf("next build was told to publish %s, but S3 lost that NAR", told[key])
	}

	for _, k := range []string{next.nars[0], key} {
		body, err := json.Marshal(map[string]any{"object_key": k, "push_id": resp.ID})
		ok(t, err)
		testRequest(t, &TestRequest{method: "POST", path: "/api/uploads/complete", body: body, handler: service.CompleteUploadHandler})
	}

	completePush(t, service, resp.ID)

	if n := countRows(t, service, `SELECT count(*) FROM objects WHERE key = $1 AND refs = $2`, key, next.nars); n != 1 {
		t.Errorf("narinfo %s does not refer to the NAR it was uploaded with alone", key)
	}
}

// S3 lost the narinfo file of a committed build, not its NAR. A verifying
// push of another build is told to upload the narinfo, and publishes its own.
func TestClaim_LostNarinfoIsReplaced(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	lost, next := newBuild(1, 1, 1), newBuild(1, 2, 1)
	key := lost.keys()[0]

	lost.commit(t, service)
	putObject(t, service, lost.nars[0])

	resp := verifyingPush(t, service, next)

	if _, pending := resp.PendingObjects[key]; !pending {
		t.Fatalf("narinfo %s is not to be uploaded again: %v", key, resp.PendingObjects)
	}

	if told := next.sign(t, service, resp.ID); told[key] != next.nars[0] {
		t.Errorf("next build was told to publish %s, whose narinfo S3 lost", told[key])
	}
}

// A verifying push finds the lost NAR but never finishes. A later push of
// the lost build that does not verify uploads the NAR again with its
// narinfo.
func TestClaim_LostNarIsUploadedAgain(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	lost, next := newBuild(1, 1, 1), newBuild(1, 2, 1)
	key := lost.keys()[0]

	lost.commit(t, service)
	putObject(t, service, key)
	verifyingPush(t, service, next)

	again := createPush(t, service, lost.keys(), []map[string]any{
		{"key": key, "type": "narinfo", "refs": []string{lost.nars[0]}},
		{"key": lost.nars[0], "type": "nar", "refs": []string{}},
	})

	for _, k := range []string{key, lost.nars[0]} {
		if _, pending := again.PendingObjects[k]; !pending {
			t.Errorf("%s is not to be uploaded again, though S3 lost the NAR: %v", k, again.PendingObjects)
		}
	}
}

// GC marked a build twice, so it is due to be swept. A verifying push of it
// finds its rows tombstoned already: S3 did not lose them since, and the
// marks, which time the sweep, stay as GC set them.
func TestClaim_MarkedObjectsKeepTheirMarks(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	bld := newBuild(1, 1, 1)
	bld.commit(t, service)
	putObject(t, service, bld.keys()[0])
	putObject(t, service, bld.nars[0])

	for range 2 {
		testRequest(t, &TestRequest{
			method:  "DELETE",
			path:    "/api/closures?older-than=0s&failed-uploads-older-than=1h",
			handler: service.CleanupClosuresOlder,
		})

		if status := waitForGC(t, service); status.State != api.GCTaskStateSucceeded {
			t.Fatalf("garbage collection ended as %s", status.State)
		}
	}

	const marks = `SELECT key, first_deleted_at::text, deleted_at::text FROM objects
		WHERE key = any($1) AND deleted_at > first_deleted_at ORDER BY key`

	keys := []string{bld.keys()[0], bld.nars[0]}

	read := func() [][3]string {
		rows, err := service.Pool.Query(t.Context(), marks, keys)
		ok(t, err)

		defer rows.Close()

		var out [][3]string

		for rows.Next() {
			var r [3]string
			ok(t, rows.Scan(&r[0], &r[1], &r[2]))
			out = append(out, r)
		}

		ok(t, rows.Err())

		return out
	}

	before := read()
	if len(before) != len(keys) {
		t.Fatalf("GC marked %v twice, want %v", before, keys)
	}

	verifyingPush(t, service, bld)

	if after := read(); !slices.Equal(after, before) {
		t.Errorf("marks GC set were changed from %v to %v", before, after)
	}
}

// Two verifying pushes find the same lost NAR. The first publishes its build
// while the second checks S3, and the second then publishes that build too.
func TestClaim_RepublishedBuildStaysPublished(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	lost, first, second := newBuild(1, 1, 1), newBuild(1, 2, 1), newBuild(1, 3, 1)
	key := lost.keys()[0]

	lost.commit(t, service)
	putObject(t, service, key)

	var fired atomic.Bool

	afterQuery(t, service, "GetExistingObjects", func() {
		if fired.Swap(true) {
			return
		}

		resp := verifyingPush(t, service, first)
		if told := first.sign(t, service, resp.ID); told[key] != first.nars[0] {
			t.Errorf("first build was told to publish %s", told[key])
		}

		putObject(t, service, first.nars[0])
		putObject(t, service, key)
		completePush(t, service, resp.ID)
	})

	resp := verifyingPush(t, service, second)
	if !fired.Load() {
		t.Fatal("the first push did not run while the second checked S3")
	}

	if told := second.sign(t, service, resp.ID); told[key] != first.nars[0] {
		t.Errorf("second build was told to publish %s, but the first build's %s is published", told[key], first.nars[0])
	}

	if _, err := service.MinioClient.StatObject(t.Context(), service.Bucket, key, minio.StatObjectOptions{}); err != nil {
		t.Errorf("narinfo the first build published was deleted: %v", err)
	}
}

// A limit: the lost build itself is published again, with the same refs,
// while a verifying push of another build is about to tombstone what it
// found lost. The refs do not tell the rows apart, so the push tombstones
// them, wins the narinfo, and deletes the narinfo file published meanwhile
// before it uploads its own. Until it does, the cache misses the narinfo,
// but no narinfo refers to a NAR S3 lost.
func TestClaim_SameBuildPublishedAgainIsTaken(t *testing.T) {
	t.Parallel()

	service := claimService(t)
	defer service.Close()

	lost, other := newBuild(1, 1, 1), newBuild(1, 3, 1)
	key := lost.keys()[0]

	lost.commit(t, service)
	putObject(t, service, key)

	var fired atomic.Bool

	beforeQuery(t, service, "MarkLostObjects", func() {
		if fired.Swap(true) {
			return
		}

		resp := verifyingPush(t, service, lost)
		if told := lost.sign(t, service, resp.ID); told[key] != lost.nars[0] {
			t.Errorf("lost build was told to publish %s", told[key])
		}

		putObject(t, service, lost.nars[0])
		putObject(t, service, key)
		completePush(t, service, resp.ID)
	})

	resp := verifyingPush(t, service, other)
	if !fired.Load() {
		t.Fatal("the lost build was not published again while the other push checked S3")
	}

	if told := other.sign(t, service, resp.ID); told[key] != other.nars[0] {
		t.Fatalf("other build was told to publish %s", told[key])
	}

	if _, err := service.MinioClient.StatObject(t.Context(), service.Bucket, key, minio.StatObjectOptions{}); minio.ToErrorResponse(err).Code != minio.NoSuchKey {
		t.Errorf("narinfo published again was not deleted for the other build: %v", err)
	}

	completePush(t, service, resp.ID)

	if n := countRows(t, service, `SELECT count(*) FROM objects WHERE key = $1 AND refs = $2 AND deleted_at IS NULL`, key, other.nars); n != 1 {
		t.Errorf("narinfo %s does not refer to the other build's NAR alone", key)
	}
}
