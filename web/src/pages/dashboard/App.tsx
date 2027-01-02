import { useEffect, useState, type SubmitEvent } from "react";
import { Mark } from "@/components/checkpoint/Mark";
import * as api from "./api";
import { Dashboard } from "./Dashboard";
import { FIELD } from "./words";

export function App() {
  const [user, setUser] = useState<string | null | undefined>(undefined); // undefined until known
  const [problem, setProblem] = useState("");

  useEffect(() => {
    const stop = new AbortController();
    api.me(stop.signal).then(
      (answer) => setUser(answer.user),
      (error) => {
        if (stop.signal.aborted) return;
        setUser(null);
        if (!(error instanceof api.ApiError && error.status === 401)) setProblem(error.message);
      },
    );
    return () => stop.abort();
  }, []);

  if (user === undefined) return <div className="floor-grid min-h-dvh" aria-busy="true" />;
  if (user === null) return <Login problem={problem} onLogin={(name) => (setProblem(""), setUser(name))} />;
  return <LoggedIn user={user} onLogout={(why = "") => (setProblem(why), setUser(null))} />;
}

function Login({ problem, onLogin }: { problem: string; onLogin: (user: string) => void }) {
  const [error, setError] = useState(problem);
  const [busy, setBusy] = useState(false);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    try {
      onLogin((await api.login(String(form.get("user")), String(form.get("password")))).user);
    } catch (reason) {
      const wrong = reason instanceof api.ApiError && reason.status === 401;
      setError(wrong ? "This user and password do not match." : (reason as Error).message);
      setBusy(false);
    }
  };

  return (
    <main className="floor-grid grid min-h-dvh place-items-center px-6 py-12">
      <form onSubmit={submit} className="w-full max-w-sm rounded-lg border border-steel bg-bay-deep p-7">
        <Mark className="size-10" />
        <h1 className="mt-5 text-2xl font-bold tracking-tight">BOOM STACK dashboard</h1>
        <label className="mt-6 block text-sm">
          User
          <input name="user" autoComplete="username" autoCapitalize="none" spellCheck={false} required maxLength={60} className={`${FIELD} mt-1.5 w-full text-base`} />
        </label>
        <label className="mt-4 block text-sm">
          Password
          <input name="password" type="password" autoComplete="current-password" required className={`${FIELD} mt-1.5 w-full text-base`} />
        </label>
        <p role="alert" className="mt-3 min-h-5 text-sm text-block">{error}</p>
        <button disabled={busy} className="mt-2 min-h-11 w-full rounded-full bg-hazard font-semibold text-ink hover:bg-hazard-ink disabled:opacity-60">
          {busy ? "Logging in…" : "Log in"}
        </button>
      </form>
    </main>
  );
}

function LoggedIn({ user, onLogout }: { user: string; onLogout: (why?: string) => void }) {
  const [problem, setProblem] = useState("");
  const ended = () => onLogout("Your login has ended. Log in again.");
  const leave = async () => {
    try {
      await api.logout();
      onLogout();
    } catch (error) {
      if (error instanceof api.ApiError && error.status === 401) ended();
      else setProblem((error as Error).message);
    }
  };
  return (
    <Dashboard source={api.server} onEnded={ended}>
      {(lanes, body) => (
        <div className="floor-grid min-h-dvh pb-16">
          <header className="mx-auto flex max-w-304 flex-wrap items-center gap-x-6 gap-y-2 px-5 py-4 md:px-10">
            <h1 className="flex items-center gap-3 text-lg font-bold tracking-tight">
              <Mark className="size-8" />
              <span translate="no" className="font-stretch-85%">BOOM STACK</span>
              <span className="sr-only">dashboard</span>
            </h1>
            {lanes}
            <p className="ml-auto flex items-center gap-4 text-sm text-fog">
              <span role="alert" className="text-warn">{problem}</span>
              <span className="wrap-anywhere">{user}</span>
              <button type="button" onClick={leave} className="min-h-11 text-chalk underline-offset-4 hover:underline">Log out</button>
            </p>
          </header>
          <main className="mx-auto max-w-304 px-5 md:px-10">{body}</main>
        </div>
      )}
    </Dashboard>
  );
}
