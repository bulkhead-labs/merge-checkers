import { useCallback, useEffect, useReducer, useState } from "react";
import type { ApiClient, Session } from "./api/client";
import {
  defaultStorage,
  errorMessage,
  forgetCredentialId,
  loadSession,
  signInWithPasskey,
  signOut as signOutFlow,
  type StorageLike,
} from "./auth/flows";
import type { WebAuthnClient } from "./auth/webauthn";
import { safeInternalPath } from "./routes";

export interface SessionManagerOptions {
  client: ApiClient;
  webauthn: WebAuthnClient;
  storage?: StorageLike | null;
  initialSession?: Session | null;
}

export type SessionStatus = "loading" | "ready" | "error";

export interface SessionState {
  status: SessionStatus;
  session: Session | null;
  returnTo: string | null;
  bootError: string | null;
}

export type SessionAction =
  | { type: "boot-retrying" }
  | { type: "boot-loaded"; session: Session | null }
  | { type: "boot-failed"; message: string }
  | { type: "signed-in"; session: Session }
  | { type: "signed-out" }
  | { type: "unauthorized"; returnTo: string | null }
  | { type: "clear-return-to" };

export function initialSessionState(initialSession?: Session | null): SessionState {
  const hasInitial = initialSession !== undefined;
  return {
    status: hasInitial ? "ready" : "loading",
    session: initialSession ?? null,
    returnTo: null,
    bootError: null,
  };
}

export function sessionReducer(state: SessionState, action: SessionAction): SessionState {
  switch (action.type) {
    case "boot-retrying":
      return { ...state, status: "loading", bootError: null };
    case "boot-loaded":
      return { ...state, status: "ready", session: action.session, bootError: null };
    case "boot-failed":
      // Non-401 boot failures are not "signed out": keep an error state with retry.
      return { ...state, status: "error", session: null, bootError: action.message };
    case "signed-in":
      return { ...state, status: "ready", session: action.session, bootError: null };
    case "signed-out":
      // Only called after signOutFlow resolves (401 resolves as signed out).
      return { ...state, status: "ready", session: null, returnTo: null };
    case "unauthorized":
      return { ...state, status: "ready", session: null, returnTo: action.returnTo };
    case "clear-return-to":
      return { ...state, returnTo: null };
  }
}

export interface SessionManager {
  status: SessionStatus;
  session: Session | null;
  returnTo: string | null;
  bootError: string | null;
  retrySession(): void;
  signIn(): Promise<Session>;
  signOut(): Promise<void>;
  handleUnauthorized(currentPath: string): void;
  clearReturnTo(): void;
}

export function useSessionManager(options: SessionManagerOptions): SessionManager {
  const hasInitial = options.initialSession !== undefined;
  const [state, dispatch] = useReducer(sessionReducer, options.initialSession, initialSessionState);
  const [bootAttempt, setBootAttempt] = useState(0);

  useEffect(() => {
    if (hasInitial) {
      return;
    }
    let cancelled = false;
    loadSession(options.client)
      .then((loaded) => {
        if (!cancelled) {
          dispatch({ type: "boot-loaded", session: loaded });
        }
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          dispatch({
            type: "boot-failed",
            message: errorMessage(error) || "Could not check your session.",
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [hasInitial, options.client, bootAttempt]);

  const retrySession = useCallback(() => {
    dispatch({ type: "boot-retrying" });
    setBootAttempt((n) => n + 1);
  }, []);

  const signIn = useCallback(async () => {
    const next = await signInWithPasskey({
      client: options.client,
      webauthn: options.webauthn,
      storage: options.storage ?? defaultStorage(),
    });
    dispatch({ type: "signed-in", session: next });
    return next;
  }, [options.client, options.webauthn, options.storage]);

  const signOut = useCallback(async () => {
    await signOutFlow({
      client: options.client,
      webauthn: options.webauthn,
      storage: options.storage ?? defaultStorage(),
    });
    // Clear local session state only once the server sign-out resolved;
    // a non-401 failure keeps the signed-in state so the user can retry.
    dispatch({ type: "signed-out" });
  }, [options.client, options.webauthn, options.storage]);

  const handleUnauthorized = useCallback(
    (currentPath: string) => {
      forgetCredentialId(options.storage ?? defaultStorage());
      dispatch({ type: "unauthorized", returnTo: safeInternalPath(currentPath) });
    },
    [options.storage],
  );

  const clearReturnTo = useCallback(() => dispatch({ type: "clear-return-to" }), []);

  return {
    status: state.status,
    session: state.session,
    returnTo: state.returnTo,
    bootError: state.bootError,
    retrySession,
    signIn,
    signOut,
    handleUnauthorized,
    clearReturnTo,
  };
}
