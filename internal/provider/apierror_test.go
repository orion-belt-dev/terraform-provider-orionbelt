package provider

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

func TestIsNotFoundPrefersKind(t *testing.T) {
	t.Parallel()
	if !isNotFound(&sdk.APIError{StatusCode: http.StatusOK, Kind: apiKindNotFound}) {
		t.Fatal("kind not_found should win over status")
	}
	if !isNotFound(&sdk.APIError{StatusCode: http.StatusNotFound}) {
		t.Fatal("status 404 without kind should still match")
	}
	if isNotFound(&sdk.APIError{StatusCode: http.StatusNotFound, Kind: apiKindConflict}) {
		t.Fatal("conflict kind must not look like not_found")
	}
	if isNotFound(errors.New("nope")) {
		t.Fatal("non-API errors are not not_found")
	}
}

func TestFormatAPIErrorKinds(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		apiKindForbidden:       "role that allows",
		apiKindConflict:        "already exists",
		apiKindUnavailable:     "temporarily unavailable",
		apiKindUnauthenticated: "ORIONBELT_API_KEY",
		apiKindInvalid:         "rejected as invalid",
		apiKindInternal:        "internal error",
	}
	for kind, want := range cases {
		got := formatAPIError(&sdk.APIError{StatusCode: 400, Kind: kind, Message: "boom"})
		if !strings.Contains(got, want) {
			t.Errorf("kind %s: got %q, want substring %q", kind, got, want)
		}
	}
	if formatAPIError(errors.New("plain")) != "plain" {
		t.Fatal("non-API errors should pass through")
	}
}

func TestReadRetryUnavailableThenOK(t *testing.T) {
	t.Parallel()
	calls := 0
	err := readRetry(context.Background(), func(context.Context) error {
		calls++
		if calls < 3 {
			return &sdk.APIError{StatusCode: http.StatusServiceUnavailable, Kind: apiKindUnavailable, Message: "down"}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestReadRetryCapsUnavailable(t *testing.T) {
	t.Parallel()
	// Shrink backoff for the test by using a cancelled-after-budget path is hard;
	// instead count attempts at the public constant.
	start := time.Now()
	calls := 0
	err := readRetry(context.Background(), func(context.Context) error {
		calls++
		return &sdk.APIError{StatusCode: http.StatusServiceUnavailable, Kind: apiKindUnavailable, Message: "down"}
	})
	if !isUnavailable(err) {
		t.Fatalf("want unavailable, got %v", err)
	}
	if calls != readRetryAttempts {
		t.Fatalf("calls = %d, want %d", calls, readRetryAttempts)
	}
	if time.Since(start) < readRetryBase {
		t.Fatal("expected some backoff delay")
	}
}

func TestReadRetryDoesNotRetryForbidden(t *testing.T) {
	t.Parallel()
	calls := 0
	err := readRetry(context.Background(), func(context.Context) error {
		calls++
		return &sdk.APIError{StatusCode: http.StatusForbidden, Kind: apiKindForbidden, Message: "no"}
	})
	if apiErrorOf(err) == nil || apiErrorOf(err).Kind != apiKindForbidden {
		t.Fatalf("want forbidden, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestReadRetryValue(t *testing.T) {
	t.Parallel()
	got, err := readRetryValue(context.Background(), func(context.Context) (string, error) {
		return "ok", nil
	})
	if err != nil || got != "ok" {
		t.Fatalf("got %q err %v", got, err)
	}
}
