package provider

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/orion-belt-dev/orion-belt/pkg/sdk"
)

const (
	apiKindInvalid         = "invalid"
	apiKindUnauthenticated = "unauthenticated"
	apiKindForbidden       = "forbidden"
	apiKindNotFound        = "not_found"
	apiKindConflict        = "conflict"
	apiKindUnavailable     = "unavailable"
	apiKindInternal        = "internal"
)

// readRetryAttempts is the most times a read may call the gateway when it
// answers unavailable. The first attempt counts, so 4 means three retries.
const readRetryAttempts = 4

// readRetryBase is the delay before the first unavailable retry.
const readRetryBase = 200 * time.Millisecond

func apiErrorOf(err error) *sdk.APIError {
	var apiErr *sdk.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	return nil
}

func isNotFound(err error) bool {
	apiErr := apiErrorOf(err)
	if apiErr == nil {
		return false
	}
	if apiErr.Kind == apiKindNotFound {
		return true
	}
	return apiErr.Kind == "" && apiErr.StatusCode == http.StatusNotFound
}

func isUnavailable(err error) bool {
	apiErr := apiErrorOf(err)
	if apiErr == nil {
		return false
	}
	if apiErr.Kind == apiKindUnavailable {
		return true
	}
	return apiErr.Kind == "" && apiErr.StatusCode == http.StatusServiceUnavailable
}

// formatAPIError turns a gateway error into operator-facing detail. Non-API
// errors are returned unchanged.
func formatAPIError(err error) string {
	if err == nil {
		return ""
	}
	apiErr := apiErrorOf(err)
	if apiErr == nil {
		return err.Error()
	}
	base := apiErr.Error()
	switch apiErr.Kind {
	case apiKindForbidden:
		return base + "; the API key needs a role that allows this action"
	case apiKindConflict:
		return base + "; an object with this identity already exists"
	case apiKindUnavailable:
		return base + "; the gateway or a dependency is temporarily unavailable, retry the read"
	case apiKindUnauthenticated:
		return base + "; check ORIONBELT_API_KEY or the provider api_key"
	case apiKindInvalid:
		return base + "; the request was rejected as invalid"
	case apiKindInternal:
		return base + "; the gateway hit an internal error"
	default:
		return base
	}
}

func addAPIError(diags *diag.Diagnostics, summary string, err error) {
	diags.AddError(summary, formatAPIError(err))
}

// readRetry runs op, retrying only when the gateway answers unavailable.
// Mutating calls must not use this helper.
func readRetry(ctx context.Context, op func(context.Context) error) error {
	var err error
	for attempt := 0; attempt < readRetryAttempts; attempt++ {
		if attempt > 0 {
			delay := readRetryBase << (attempt - 1)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				if err != nil {
					return err
				}
				return ctx.Err()
			case <-timer.C:
			}
		}
		err = op(ctx)
		if err == nil || !isUnavailable(err) {
			return err
		}
	}
	return err
}

// readRetryValue is readRetry for operations that return a value.
func readRetryValue[T any](ctx context.Context, op func(context.Context) (T, error)) (T, error) {
	var zero T
	var out T
	err := readRetry(ctx, func(ctx context.Context) error {
		var callErr error
		out, callErr = op(ctx)
		return callErr
	})
	if err != nil {
		return zero, err
	}
	return out, nil
}
