import React, { useEffect, useState } from "react";
export default function McpConnections({ api }) {
  const [data, setData] = useState(null),
    [label, setLabel] = useState(""),
    [prepare, setPrepare] = useState(false),
    [minutes, setMinutes] = useState(15),
    [confirmed, setConfirmed] = useState(false),
    [secret, setSecret] = useState(null),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const refresh = async () => setData(await api("mcp/connections"));
  useEffect(() => {
    refresh().catch((e) => setError(e.message));
    const clear = () => setSecret(null);
    window.addEventListener("blur", clear);
    return () => window.removeEventListener("blur", clear);
  }, []);
  async function run(fn) {
    setBusy(true);
    setError("");
    try {
      await fn();
      await refresh();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel mcp-connections">
      <h2>MCP connections</h2>
      <p>
        Connect an MCP client to inspect controller policies, validate changes
        and prepare unsigned proposals. Signing, submitting, executing and
        activating remain in the existing Safe approval flow.
      </p>
      <p>
        Endpoint: <code>https://tld.bittrees.org/api/mcp</code>
      </p>
      <p>
        Use Streamable HTTP with an Authorization bearer header. Automatic OAuth
        sign-in is not available in this version; your client must support a
        custom header or an environment variable for its bearer token.
      </p>
      {error && (
        <p role="alert" className="alert error">
          {error}
        </p>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          run(async () => {
            setSecret(null);
            const issued = await api("mcp/connections", {
              label,
              prepare,
              minutes: Number(minutes),
            });
            setSecret(issued);
            setConfirmed(false);
          });
        }}
      >
        <label>
          Connection name
          <input
            required
            maxLength={80}
            value={label}
            onChange={(e) => {
              setLabel(e.target.value);
              setConfirmed(false);
            }}
          />
        </label>
        <label>
          Expires in minutes
          <input
            type="number"
            required
            min={5}
            max={60}
            value={minutes}
            onChange={(e) => {
              setMinutes(e.target.value);
              setConfirmed(false);
            }}
          />
        </label>
        <label className="mcp-choice">
          <input
            type="checkbox"
            checked={prepare}
            disabled={!data?.canPrepare}
            onChange={(e) => {
              setPrepare(e.target.checked);
              setConfirmed(false);
            }}
          />
          Allow unsigned proposal preparation
        </label>
        <p>
          Without preparation permission, this connection can only read and
          validate. Access is rechecked on every request. Signing out ends
          connections tied to that session.
        </p>
        <label className="mcp-choice">
          <input
            type="checkbox"
            checked={confirmed}
            onChange={(e) => setConfirmed(e.target.checked)}
          />
          I approve this client’s selected access and expiry.
        </label>
        <button className="primary" disabled={busy || !confirmed || !data}>
          Create connection
        </button>
        <p className="help">
          A wallet sign-in within the last five minutes is required to create a
          connection.
        </p>
      </form>
      {secret && (
        <section aria-label="New MCP credential">
          <h3>Copy this token now</h3>
          <p>
            Shown once. Keep it in your client’s secret storage. It clears when
            this window loses focus.
          </p>
          <label>
            Bearer token
            <textarea aria-label="Bearer token" readOnly value={secret.token} />
          </label>
          <p>Expires {new Date(secret.expiresAt).toLocaleString()}</p>
          <button className="secondary" onClick={() => setSecret(null)}>
            Hide token
          </button>
        </section>
      )}
      <h3>Your connections</h3>
      {!data?.items.length && <p>No connections.</p>}
      {data?.items.map((c) => (
        <article className="mcp-connection" key={c.id}>
          <strong>{c.label}</strong>
          <p>
            {c.scopes.includes("controller:prepare")
              ? "Read, validate and prepare"
              : "Read and validate"}{" "}
            ·{" "}
            {c.revoked_at
              ? "Revoked"
              : Date.parse(c.expires_at) <= Date.now()
                ? "Expired"
                : "Expires " + new Date(c.expires_at).toLocaleString()}
          </p>
          <button
            className="secondary"
            disabled={busy || Boolean(c.revoked_at)}
            onClick={() => run(() => api("mcp/revoke", { id: c.id }))}
          >
            Revoke {c.label}
          </button>
        </article>
      ))}
    </section>
  );
}
