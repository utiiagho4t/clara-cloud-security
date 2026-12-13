import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "./api";

interface State<T> {
  data: T | null;
  error: ApiError | null;
  loading: boolean;
}

/**
 * Load something from the API and keep the three states a screen has to
 * handle: loading, failed, and loaded. Every surface renders all three —
 * a spinner that never resolves and a blank panel look identical to a user,
 * and only one of them is a bug they can do anything about.
 */
export function useAsync<T>(fetcher: () => Promise<T>, deps: unknown[] = []) {
  const [state, setState] = useState<State<T>>({ data: null, error: null, loading: true });
  const alive = useRef(true);
  const run = useRef(fetcher);
  run.current = fetcher;

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const reload = useCallback(async () => {
    setState((prev) => ({ ...prev, loading: true }));
    try {
      const data = await run.current();
      if (alive.current) setState({ data, error: null, loading: false });
    } catch (err) {
      if (alive.current) {
        setState({
          data: null,
          error: err instanceof ApiError ? err : new ApiError("unknown", String(err), 0),
          loading: false,
        });
      }
    }
  }, []);

  useEffect(() => {
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { ...state, reload };
}
