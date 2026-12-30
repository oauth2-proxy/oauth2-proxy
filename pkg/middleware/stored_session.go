package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/justinas/alice"
	middlewareapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/middleware"
	sessionsapi "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/logger"
	"github.com/oauth2-proxy/oauth2-proxy/v7/providers"
)

const (
	// When attempting to obtain the lock, if it's not done before this timeout
	// then exit and fail the refresh attempt.
	// TODO: This should probably be configurable by the end user.
	sessionRefreshObtainTimeout = 5 * time.Second

	// Maximum time allowed for a session refresh attempt.
	// If the refresh request isn't finished within this time, the lock will be
	// released.
	// TODO: This should probably be configurable by the end user.
	sessionRefreshLockDuration = 2 * time.Second

	// How long to wait after failing to obtain the lock before trying again.
	// TODO: This should probably be configurable by the end user.
	sessionRefreshRetryPeriod = 10 * time.Millisecond
)

// errValidationUnavailable means the provider could not be asked whether the
// session is still valid. The session must not be used, but must be kept.
var errValidationUnavailable = errors.New("session validation is unavailable")

// isFatalRefreshError checks if a refresh error indicates a revoked or
// non-existent session that should be immediately invalidated.
// Fatal errors indicate the session is no longer valid at the provider level.
// Non-fatal errors (network issues, timeouts) should not invalidate the session.
//
// Only checks standard OAuth2 error codes (RFC 6749 Section 5.2).
// Does NOT check error_description strings as they are optional and provider-specific.
func isFatalRefreshError(err error) bool {
	if err == nil {
		return false
	}

	// Only check standard OAuth2 error codes (RFC 6749 Section 5.2)
	// Do NOT check error_description strings as they are optional and provider-specific
	fatalErrors := []string{
		"invalid_grant",  // refresh token revoked, expired, or session terminated
		"invalid_client", // client credentials no longer valid
	}

	for _, fe := range fatalErrors {
		if strings.Contains(err.Error(), fe) {
			return true
		}
	}
	return false
}

// StoredSessionLoaderOptions contains all of the requirements to construct
// a stored session loader.
// All options must be provided.
type StoredSessionLoaderOptions struct {
	// Session storage backend
	SessionStore sessionsapi.SessionStore

	// How often should sessions be refreshed
	RefreshPeriod time.Duration

	// Provider based session refreshing
	RefreshSession func(context.Context, *sessionsapi.SessionState) (bool, error)

	// Provider based session validation.
	// If the sesssion is older than `RefreshPeriod` but the provider doesn't
	// refresh it, we must re-validate using this validation.
	ValidateSession func(context.Context, *sessionsapi.SessionState) bool
}

// NewStoredSessionLoader creates a new storedSessionLoader which loads
// sessions from the session store.
// If no session is found, the request will be passed to the nex handler.
// If a session was loader by a previous handler, it will not be replaced.
func NewStoredSessionLoader(opts *StoredSessionLoaderOptions) alice.Constructor {
	ss := &storedSessionLoader{
		store:            opts.SessionStore,
		refreshPeriod:    opts.RefreshPeriod,
		sessionRefresher: opts.RefreshSession,
		sessionValidator: opts.ValidateSession,
	}
	return ss.loadSession
}

// storedSessionLoader is responsible for loading sessions from cookie
// identified sessions in the session store.
type storedSessionLoader struct {
	store            sessionsapi.SessionStore
	refreshPeriod    time.Duration
	sessionRefresher func(context.Context, *sessionsapi.SessionState) (bool, error)
	sessionValidator func(context.Context, *sessionsapi.SessionState) bool
}

// loadSession attempts to load a session as identified by the request cookies.
// If no session is found, the request will be passed to the next handler.
// If a session was loader by a previous handler, it will not be replaced.
func (s *storedSessionLoader) loadSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		scope := middlewareapi.GetRequestScope(req)
		// If scope is nil, this will panic.
		// A scope should always be injected before this handler is called.
		if scope.Session != nil {
			// The session was already loaded, pass to the next handler
			next.ServeHTTP(rw, req)
			return
		}

		session, err := s.getValidatedSession(rw, req)
		if errors.Is(err, errValidationUnavailable) {
			logger.Errorf("Error loading cookied session: %v, keeping session", err)
			scope.SessionValidationUnavailable = true
		} else if err != nil && !errors.Is(err, http.ErrNoCookie) {
			// In the case when there was an error loading the session,
			// we should clear the session
			logger.Errorf("Error loading cookied session: %v, removing session", err)
			err = s.store.Clear(rw, req)
			if err != nil {
				logger.Errorf("Error removing session: %v", err)
			}
		}

		// Add the session to the scope if it was found
		scope.Session = session
		next.ServeHTTP(rw, req)
	})
}

// getValidatedSession is responsible for loading a session and making sure
// that it is valid.
func (s *storedSessionLoader) getValidatedSession(rw http.ResponseWriter, req *http.Request) (*sessionsapi.SessionState, error) {
	session, err := s.store.Load(req)
	if err != nil || session == nil {
		// No session was found in the storage or error occurred, nothing more to do
		return nil, err
	}

	err = s.refreshSessionIfNeeded(rw, req, session)
	if err != nil {
		return nil, fmt.Errorf("error refreshing access token for session (%s): %w", session, err)
	}

	return session, nil
}

// refreshSessionIfNeeded will attempt to refresh a session if the session
// is older than the refresh period.
// Success or fail, we will then validate the session.
func (s *storedSessionLoader) refreshSessionIfNeeded(rw http.ResponseWriter, req *http.Request, session *sessionsapi.SessionState) error {
	if !needsRefresh(s.refreshPeriod, session) {
		// Refresh is disabled or the session is not old enough, do nothing
		return nil
	}

	var lockObtained bool
	ctx, cancel := context.WithTimeout(context.Background(), sessionRefreshObtainTimeout)
	defer cancel()

	for !lockObtained {
		select {
		case <-ctx.Done():
			return errors.New("timeout obtaining session lock")
		default:
			err := session.ObtainLock(req.Context(), sessionRefreshLockDuration)
			if err != nil && !errors.Is(err, sessionsapi.ErrLockNotObtained) {
				return fmt.Errorf("error occurred while trying to obtain lock: %v", err)
			} else if errors.Is(err, sessionsapi.ErrLockNotObtained) {
				time.Sleep(sessionRefreshRetryPeriod)
				continue
			}
			// No error means we obtained the lock
			lockObtained = true
		}
	}

	// The rest of this function is carried out under lock, but we must release it
	// wherever we exit from this function.
	defer func() {
		if session == nil {
			return
		}
		if err := session.ReleaseLock(req.Context()); err != nil {
			logger.Errorf("unable to release lock: %v", err)
		}
	}()

	// Reload the session in case it was changed underneath us.
	freshSession, err := s.store.Load(req)
	if err != nil {
		return fmt.Errorf("could not load session: %v", err)
	}
	if freshSession == nil {
		return errors.New("session no longer exists, it may have been removed by another request")
	}
	// Restore the state of the fresh session into the original pointer.
	// This is important so that changes are passed up the to the parent scope.
	lock := session.Lock
	*session = *freshSession

	// Ensure we maintain the session lock after we have refreshed the session.
	// Loading from the session store creates a new lock in the session.
	session.Lock = lock

	if !needsRefresh(s.refreshPeriod, session) {
		// The session must have already been refreshed while we were waiting to
		// obtain the lock.
		return nil
	}

	// We are holding the lock and the session needs a refresh
	logger.Printf("Refreshing session - User: %s; SessionAge: %s", session.User, session.Age())
	createdAt := session.CreatedAt
	err = s.refreshSession(rw, req, session)
	refreshNotImplemented := errors.Is(err, providers.ErrNotImplemented)
	if err != nil && !refreshNotImplemented {
		logger.Errorf("Unable to refresh session: %v", err)

		// Check if this is a fatal error that indicates the session is revoked
		// or no longer valid at the provider level
		if isFatalRefreshError(err) {
			logger.Printf("Fatal refresh error detected (session revoked or invalid), clearing session for user: %s", session.User)

			// Clear the session from storage (Redis) and remove the cookie
			if err := s.store.Clear(rw, req); err != nil {
				logger.Errorf("failed clearing session: %v", err)
			}

			// Return error immediately to force re-authentication
			return fmt.Errorf("session invalidated due to fatal refresh error: %w", err)
		}

		// For non-fatal errors (network issues, timeouts), keep the session
		// and let validateSession determine if it's still usable
	}

	// Validate all sessions after any Redeem/Refresh operation (fail or success)
	err = s.validateSession(req.Context(), session)
	switch {
	case err == nil && refreshNotImplemented:
		// Reset the refresh timer so that `ValidateSession` isn't triggered on every
		// subsequent request. Only do this after validating the session: once the
		// timer is reset, other requests use the session without validating it.
		if err := s.resetRefreshTimer(rw, req, session); err != nil {
			logger.Errorf("Unable to reset the refresh timer: %v", err)
		}
	case errors.Is(err, errValidationUnavailable) && session.CreatedAt != createdAt:
		// The refreshed tokens were already saved with a new timer. Put the old one
		// back, so that the next request validates the session again.
		session.CreatedAt = createdAt
		if err := s.store.Save(rw, req, session); err != nil {
			logger.Errorf("Unable to restore the refresh timer: %v", err)
		}
	}
	return err
}

// needsRefresh determines whether we should attempt to refresh a session or not.
func needsRefresh(refreshPeriod time.Duration, session *sessionsapi.SessionState) bool {
	return refreshPeriod > time.Duration(0) && session.Age() > refreshPeriod
}

// refreshSession attempts to refresh the session with the provider
// and will save the session if it was updated.
// It returns `ErrNotImplemented` if the provider doesn't implement `RefreshSession`.
func (s *storedSessionLoader) refreshSession(rw http.ResponseWriter, req *http.Request, session *sessionsapi.SessionState) error {
	refreshed, err := s.sessionRefresher(req.Context(), session)
	if errors.Is(err, providers.ErrNotImplemented) {
		return err
	}
	if err != nil {
		return fmt.Errorf("error refreshing tokens: %v", err)
	}

	// Session not refreshed, nothing to persist.
	if !refreshed {
		logger.Printf("Session not refreshed - User: %s; no refresh token available or provider returned false", session.User)
		return nil
	}

	// If we refreshed, reset the refresh timer (in case underlying provider
	// implementations forget) and save the session.
	return s.resetRefreshTimer(rw, req, session)
}

// resetRefreshTimer updates the `CreatedAt` time and saves the session.
func (s *storedSessionLoader) resetRefreshTimer(rw http.ResponseWriter, req *http.Request, session *sessionsapi.SessionState) error {
	session.CreatedAtNow()
	if err := s.store.Save(rw, req, session); err != nil {
		logger.PrintAuthf(session.Email, req, logger.AuthError, "error saving session: %v", err)
		return fmt.Errorf("error saving session: %v", err)
	}
	return nil
}

// validateSession checks whether the session has expired and performs
// provider validation on the session.
// An error implies the session is not longer valid, except for
// `errValidationUnavailable`.
func (s *storedSessionLoader) validateSession(ctx context.Context, session *sessionsapi.SessionState) error {
	if session.IsExpired() {
		return errors.New("session is expired")
	}

	if !s.sessionValidator(ctx, session) {
		if session.ValidationUnavailable {
			return errValidationUnavailable
		}
		return errors.New("session is invalid")
	}

	return nil
}
