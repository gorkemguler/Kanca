import { useEffect, useState } from "react";
import { api, copyText, MobileSetup, on, TrustStatus } from "../lib/api";
import { errText } from "../lib/text";
import HostList from "./HostList";

export default function SettingsView() {
  const [ca, setCa] = useState("");
  const [copied, setCopied] = useState(false);
  const [browserMsg, setBrowserMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [extDir, setExtDir] = useState("");
  const [extErr, setExtErr] = useState("");

  const openBrowser = async () => {
    setBrowserMsg(null);
    try {
      const name = await api.openBrowser();
      setBrowserMsg({ ok: true, text: `Opened ${name}. It starts on http://kanca/, which confirms the routing.` });
    } catch (e: any) {
      setBrowserMsg({ ok: false, text: String(e?.message ?? e) });
    }
  };

  const getExtension = async () => {
    setExtErr("");
    try {
      setExtDir(await api.exportExtension());
    } catch (e: any) {
      setExtErr(String(e?.message ?? e));
    }
  };

  const [trust, setTrust] = useState<TrustStatus | null>(null);
  const [trustBusy, setTrustBusy] = useState(false);
  const [caMsg, setCaMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const changeTrust = async (install: boolean) => {
    setCaMsg(null);
    setTrustBusy(true);
    try {
      setTrust(install ? await api.installCA() : await api.removeCA());
      setCaMsg({ ok: true, text: install ? "Installed and trusted." : "Removed from this Mac." });
    } catch (e: any) {
      setCaMsg({ ok: false, text: String(e?.message ?? e) });
      api.getTrustStatus().then(setTrust).catch(() => {});
    } finally {
      setTrustBusy(false);
    }
  };

  const exportCA = async () => {
    setCaMsg(null);
    try {
      const path = await api.exportRootCA();
      if (path) setCaMsg({ ok: true, text: `Saved to ${path}` });
    } catch (e: any) {
      setCaMsg({ ok: false, text: String(e?.message ?? e) });
    }
  };

  // The trust banner can install the certificate too; stay in step with it.
  useEffect(() => on("trust:status", setTrust), []);

  const [pass, setPass] = useState<string[]>([]);
  const [passErr, setPassErr] = useState("");
  useEffect(() => {
    api.getPassthrough().then((hosts) => setPass(hosts ?? []), (e) => setPassErr(errText(e)));
    return on("passthrough:changed", (hosts) => setPass(hosts ?? []));
  }, []);
  const changePass = async (hosts: string[]): Promise<boolean> => {
    setPassErr("");
    try {
      await api.setPassthrough(hosts);
      return true;
    } catch (e) {
      setPassErr(errText(e));
      return false;
    }
  };

  const [mobile, setMobile] = useState<MobileSetup | null>(null);
  const [mobileBusy, setMobileBusy] = useState(false);
  const [mobileErr, setMobileErr] = useState("");
  const loadMobile = () => api.getMobileSetup().then(setMobile).catch(() => setMobile(null));

  // The proxy can be started, stopped or moved from the top bar too.
  useEffect(() => {
    loadMobile();
    return on("proxy:status", loadMobile);
  }, []);

  const setMobileAccess = async (allow: boolean) => {
    setMobileErr("");
    setMobileBusy(true);
    try {
      await api.setMobileAccess(allow);
    } catch (e: any) {
      setMobileErr(String(e?.message ?? e));
    } finally {
      setMobileBusy(false);
      loadMobile();
    }
  };
  const mobileAddrs = mobile?.addrs ?? [];
  const [mobileHost, mobilePort] = (mobileAddrs[0] ?? ":").split(":");

  useEffect(() => {
    api.getTrustStatus().then(setTrust).catch(() => setTrust(null));
    api.getRootCA().then(setCa).catch(() => setCa(""));
  }, []);

  const copy = async () => {
    if (await copyText(ca)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } else {
      setBrowserMsg({ ok: false, text: "Copy failed in this browser — select the certificate manually." });
    }
  };

  return (
    <div className="pane pad col" style={{ maxWidth: 820 }}>
      <h3>Browser setup</h3>
      <div className="setup-grid">
        <div className="setup-card">
          <div className="row">
            <b>Kanca browser</b>
            <span className="pill">easiest</span>
          </div>
          <p className="dim">
            Opens Chrome, Edge or Brave in a separate profile that is already
            routed through Kanca. HTTPS works straight away: nothing is added to
            your OS trust store and your everyday browser is untouched.
          </p>
          <div className="row">
            <button className="primary" onClick={openBrowser}>
              Open browser
            </button>
          </div>
          {browserMsg && <p className={browserMsg.ok ? "ok-text" : "err-text"}>{browserMsg.text}</p>}
        </div>
        <div className="setup-card">
          <b>Your own browser</b>
          <p className="dim">
            Add the Kanca extension to Chrome, Edge, Brave or Opera to switch
            the proxy on and off with one click.
          </p>
          <div className="row">
            <button onClick={getExtension}>Get the extension</button>
          </div>
          {extErr && <p className="err-text">{extErr}</p>}
          {extDir && (
            <ol className="steps">
              <li>
                Open <span className="mono">chrome://extensions</span> (Edge:{" "}
                <span className="mono">edge://extensions</span>).
              </li>
              <li>
                Turn on <b>Developer mode</b>.
              </li>
              <li>
                Click <b>Load unpacked</b> and choose{" "}
                <span className="mono">{extDir}</span> (opened for you).
              </li>
              <li>
                To intercept HTTPS, open <span className="mono">http://kanca/</span>{" "}
                through the proxy and trust the certificate.
              </li>
            </ol>
          )}
        </div>
        <div className="setup-card">
          <b>Phone or tablet</b>
          <p className="dim">
            Route a phone on the same Wi-Fi through Kanca by setting its proxy to
            this computer.
          </p>
          <label className="ai-option">
            <input
              type="checkbox"
              checked={!!mobile?.allowed}
              disabled={mobileBusy || !mobile}
              onChange={(e) => setMobileAccess(e.target.checked)}
            />
            <span>
              Allow devices on my network{" "}
              <span className="dim">
                — Kanca then listens on every network interface, so anyone on this
                network can use it as a proxy. Use it on networks you trust.
              </span>
            </span>
          </label>
          {mobileErr && <p className="err-text">{mobileErr}</p>}
          {mobile?.allowed && !mobile.running && (
            <p className="dim">Start the proxy in the top bar to accept connections.</p>
          )}
          {mobile?.allowed && mobile.running && mobileAddrs.length === 0 && (
            <p className="err-text">
              This computer has no private network address. Connect it to the same
              Wi-Fi as the phone.
            </p>
          )}
          {mobile?.allowed && mobile.running && mobileAddrs.length > 0 && (
            <>
              <div className="row" style={{ gap: 12, alignItems: "center" }}>
                {mobile.qr && (
                  <img
                    src={"data:image/svg+xml;utf8," + encodeURIComponent(mobile.qr)}
                    width={132}
                    height={132}
                    alt={"QR code for " + mobile.url}
                    title={"Scan to open " + mobile.url + " on the phone"}
                  />
                )}
                <div className="col" style={{ gap: 4 }}>
                  <span className="dim">Proxy for the phone:</span>
                  {mobileAddrs.map((a) => (
                    <span key={a} className="mono">
                      {a}
                    </span>
                  ))}
                </div>
              </div>
              <ol className="steps">
                <li>
                  On the phone, join the same Wi-Fi and set its proxy to{" "}
                  <b>Manual</b>: server <span className="mono">{mobileHost}</span>, port{" "}
                  <span className="mono">{mobilePort}</span>.
                </li>
                <li>
                  Open <span className="mono">http://kanca/</span> on the phone (or scan
                  the code) and install the certificate; the page has the iPhone and
                  Android steps.
                </li>
                <li className="dim">
                  Apps that pin their certificates, and most Android apps, won't show
                  their HTTPS traffic; browsers will.
                </li>
              </ol>
            </>
          )}
        </div>
      </div>

      <h3 style={{ marginTop: 24 }}>Connections Kanca leaves alone</h3>
      <div className="callout">
        Some apps only accept their own certificates, and stop working when their HTTPS
        connections are intercepted. Connections to the hosts listed here pass through
        encrypted: Kanca doesn't read or record them. A domain covers its subdomains.
      </div>
      <HostList
        hosts={pass}
        placeholder="Add a host: api.example.com or example.com"
        action="Add"
        onAdd={(h) => changePass([...pass, h])}
        onRemove={(h) => changePass(pass.filter((x) => x !== h))}
      >
        <span className="dim">None: every HTTPS connection is intercepted.</span>
      </HostList>
      {passErr && <p className="err-text">{passErr}</p>}

      <h3 style={{ marginTop: 24 }}>Root certificate authority</h3>
      <div className="callout">
        Your own browser needs to trust this certificate to intercept HTTPS (the
        Kanca browser above doesn't). The private key stays on this machine in{" "}
        <span className="mono">~/.kanca</span>. Remove the certificate when you
        are done testing. Firefox keeps its own list: <i>Settings → Privacy &amp;
        Security → View Certificates → Authorities → Import</i>.
      </div>
      {trust && (
        <p className={`trust-status ${trust.trusted ? "ok-text" : ""}`}>
          <span className={`status-dot${trust.trusted ? " on" : ""}`} />
          {trust.trusted
            ? "This computer trusts Kanca's certificates: HTTPS works in Safari, Chrome and Edge."
            : "Not trusted by this computer yet, so HTTPS sites show certificate errors in your own browser."}
        </p>
      )}
      <div className="row">
        {trust?.supported &&
          (trust.trusted ? (
            <button disabled={trustBusy} onClick={() => changeTrust(false)}>
              {trustBusy ? "Waiting for macOS…" : "Remove from this Mac"}
            </button>
          ) : (
            <button className="primary" disabled={trustBusy} onClick={() => changeTrust(true)}>
              {trustBusy ? "Waiting for macOS…" : "Install on this Mac"}
            </button>
          ))}
        <button onClick={exportCA}>Export to file…</button>
        <button onClick={copy}>{copied ? "Copied!" : "Copy PEM"}</button>
      </div>
      {trust?.supported && !trust.trusted && (
        <p className="dim">
          macOS will ask for your password or Touch ID to trust the certificate.
        </p>
      )}
      {caMsg && <p className={caMsg.ok ? "ok-text" : "err-text"}>{caMsg.text}</p>}
      <textarea
        className="payloads mono"
        style={{ minHeight: 220 }}
        readOnly
        value={ca}
      />

    </div>
  );
}
