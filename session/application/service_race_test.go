package application

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bakhod1r/guard/session/domain"
)

// gateRepo pauses the next Save until released, to hold a rotation open.
type gateRepo struct {
	*takeRepo
	armed   bool
	entered chan struct{}
	release chan struct{}
}

func (g *gateRepo) Save(ctx context.Context, s *domain.Session, ttl time.Duration) error {
	if g.armed {
		g.armed = false
		close(g.entered)
		<-g.release
	}
	return g.takeRepo.Save(ctx, s, ttl)
}

func TestRevokeAllDoesNotLeaveRotatedSessionBehind(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	repo := &gateRepo{
		takeRepo: &takeRepo{hookRepo: &hookRepo{fakeRepo: newFake()}},
		entered:  make(chan struct{}), release: make(chan struct{}),
	}
	svc := svcWith(repo, &now, 0)
	_, tok, _ := svc.Start(ctx, StartInput{UserID: "u"})

	repo.armed = true
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _, _ = svc.Rotate(ctx, tok) }()
	<-repo.entered // old session taken, new one not yet saved
	go func() { defer wg.Done(); _ = svc.RevokeAll(ctx, "u") }()
	time.Sleep(20 * time.Millisecond) // RevokeAll must be waiting on the rotation
	close(repo.release)
	wg.Wait()

	if got, _ := svc.List(ctx, "u"); len(got) != 0 {
		t.Fatalf("session survived RevokeAll: %d", len(got))
	}
}

func TestRotateWithoutTakerHasOneWinner(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	hold, release, entered := false, make(chan struct{}), make(chan struct{})
	repo := &hookRepo{fakeRepo: newFake()}
	repo.afterGet = func() {
		if hold {
			hold = false
			close(entered)
			<-release
		}
	}
	svc := svcWith(repo, &now, 0)
	_, tok, _ := svc.Start(ctx, StartInput{UserID: "u"})

	hold = true
	errs := make(chan error, 2)
	go func() { _, _, err := svc.Rotate(ctx, tok); errs <- err }()
	<-entered // first rotation read the old session
	go func() { _, _, err := svc.Rotate(ctx, tok); errs <- err }()
	time.Sleep(20 * time.Millisecond) // second one must queue behind the first
	close(release)

	var ok, lost int
	for i := 0; i < 2; i++ {
		switch err := <-errs; {
		case err == nil:
			ok++
		case errors.Is(err, domain.ErrSessionNotFound):
			lost++
		default:
			t.Fatal(err)
		}
	}
	if ok != 1 || lost != 1 {
		t.Fatalf("winners=%d losers=%d", ok, lost)
	}
	if got, _ := svc.List(ctx, "u"); len(got) != 1 {
		t.Fatalf("live sessions: %d", len(got))
	}
	if len(svc.rotating) != 0 {
		t.Fatalf("rotation locks leaked: %d", len(svc.rotating))
	}
}
