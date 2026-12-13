import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ApiError, api, setToken } from "./api";
import type { Connection, Mode, Provider, Scan, User } from "./api";

/*
  Session state, backed by the real API.

  The token lives in memory rather than in browser storage: the standalone
  preview build runs from a null origin where storage is unavailable, and a
  token in localStorage is readable by anything that manages to run script on
  the page. Signing in again after a refresh is a small cost for a prototype
  handling cloud credentials' worth of authority.
*/

export type { Connection, Scan, User } from "./api";

interface SessionValue {
  user: User | null;
  connections: Connection[];
  scan: Scan | null;
  ready: boolean;
  signIn: (email: string, password: string) => Promise<User>;
  register: (email: string, password: string, fullName?: string) => Promise<User>;
  signOut: () => void;
  addConnection: (input: {
    provider: Provider;
    mode: Mode;
    display_name: string;
    account_ref: string;
    role_arn?: string;
    region?: string;
  }) => Promise<void>;
  removeConnection: (id: string) => Promise<void>;
  startScan: () => Promise<void>;
  refreshConnections: () => Promise<void>;
}

const SessionContext = createContext<SessionValue | null>(null);

/** The five steps the orchestrator reports, per contract 1. Rendered up front
 *  so the screen shows the real shape of the work from the first frame. */
const STEPS = [
  { key: "inventory", label: "Inventorying resources" },
  { key: "policy", label: "Analysing IAM policies" },
  { key: "rbac", label: "Mapping identities and privilege" },
  { key: "threat", label: "Scanning for public exposure" },
  { key: "score", label: "Scoring against CIS benchmarks" },
];

const STEP_MS = 550;

export function SessionProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [connections, setConnections] = useState<Connection[]>([]);
  const [scan, setScan] = useState<Scan | null>(null);
  const [ready, setReady] = useState(true);
  const timers = useRef<ReturnType<typeof setTimeout>[]>([]);

  useEffect(() => () => timers.current.forEach(clearTimeout), []);

  const refreshConnections = useCallback(async () => {
    const { connections: rows } = await api.connections();
    setConnections(rows);
  }, []);

  const adopt = useCallback(
    async (result: { access_token: string; user: User }) => {
      setToken(result.access_token);
      setUser(result.user);
      try {
        await refreshConnections();
      } catch {
        setConnections([]);
      }
      return result.user;
    },
    [refreshConnections],
  );

  const signIn = useCallback(
    async (email: string, password: string) => adopt(await api.login(email, password)),
    [adopt],
  );

  const register = useCallback(
    async (email: string, password: string, fullName?: string) =>
      adopt(await api.register(email, password, fullName)),
    [adopt],
  );

  const signOut = useCallback(() => {
    timers.current.forEach(clearTimeout);
    timers.current = [];
    setToken(null);
    setUser(null);
    setConnections([]);
    setScan(null);
  }, []);

  const addConnection = useCallback<SessionValue["addConnection"]>(
    async (input) => {
      await api.addConnection(input);
      await refreshConnections();
      setUser((prev) => (prev ? { ...prev, has_connections: true } : prev));
    },
    [refreshConnections],
  );

  const removeConnection = useCallback(
    async (id: string) => {
      await api.removeConnection(id);
      await refreshConnections();
    },
    [refreshConnections],
  );

  /**
   * Kick off the real scan and walk the step list while the request is in
   * flight. The steps are a progress indicator, not invented data — the
   * findings count stays unknown until the server reports it, because a number
   * counting up before anything has been counted is a lie a security tool
   * cannot afford to tell.
   */
  const startScan = useCallback(async () => {
    timers.current.forEach(clearTimeout);
    timers.current = [];

    const startedAt = new Date().toISOString();
    setScan({
      scan_id: "pending",
      status: "running",
      started_at: startedAt,
      completed_at: null,
      progress: 0,
      current_step: STEPS[0].label,
      steps: STEPS.map((s, i) => ({ ...s, status: i === 0 ? "running" : "pending" })),
      findings_count: 0,
    });

    STEPS.forEach((_, i) => {
      timers.current.push(
        setTimeout(
          () =>
            setScan((prev) =>
              prev && prev.status === "running"
                ? {
                    ...prev,
                    progress: Math.min(0.9, (i + 1) / STEPS.length),
                    current_step: STEPS[Math.min(i + 1, STEPS.length - 1)].label,
                    steps: prev.steps.map((s, j) => ({
                      ...s,
                      status: j <= i ? "complete" : j === i + 1 ? "running" : "pending",
                    })),
                  }
                : prev,
            ),
          STEP_MS * (i + 1),
        ),
      );
    });

    try {
      const result = await api.startScan();
      timers.current.forEach(clearTimeout);
      timers.current = [];
      // Let the animation land rather than snapping to done mid-step.
      await new Promise((resolve) => setTimeout(resolve, 400));
      setScan({ ...result, progress: 1 });
      await refreshConnections();
      setUser((prev) => (prev ? { ...prev, has_connections: true } : prev));
    } catch (err) {
      timers.current.forEach(clearTimeout);
      timers.current = [];
      setScan((prev) =>
        prev
          ? {
              ...prev,
              status: "error",
              current_step: err instanceof ApiError ? err.message : "The scan failed.",
              steps: prev.steps.map((s) => (s.status === "running" ? { ...s, status: "error" } : s)),
            }
          : prev,
      );
      throw err;
    }
  }, [refreshConnections]);

  useEffect(() => setReady(true), []);

  return (
    <SessionContext.Provider
      value={{
        user, connections, scan, ready,
        signIn, register, signOut,
        addConnection, removeConnection, startScan, refreshConnections,
      }}
    >
      {children}
    </SessionContext.Provider>
  );
}

export function useSession() {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error("useSession must be used inside <SessionProvider>");
  return ctx;
}
