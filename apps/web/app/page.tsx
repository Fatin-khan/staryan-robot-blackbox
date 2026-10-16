export default function HomePage() {
  return <main className="shell">
    <header className="topbar"><div className="brand-mark">S</div><div><p className="eyebrow">STARYAN SECURITY</p><h1>Robot Blackbox Platform</h1></div><span className="status">FOUNDATION SCAFFOLD</span></header>
    <section className="hero"><p className="eyebrow">SEE · RECORD · DETECT · TRACE · PROVE</p>
      <h2>Security evidence for robotic systems.</h2>
      <p className="intro">The development foundation is running. Fleet management, event ingestion, detections, incidents, and evidence verification will be implemented against the real API.</p>
      <div className="grid">
        <article><span className="label">EDGE AGENT</span><h3>Identity & telemetry</h3><p>Enrollment, durable queue, signed event batches.</p></article>
        <article><span className="label">DETECTION</span><h3>Explainable alerts</h3><p>Deterministic rules linked to supporting events.</p></article>
        <article><span className="label">EVIDENCE</span><h3>Integrity & timeline</h3><p>Incident reconstruction and verifiable exports.</p></article>
      </div><p className="notice">Scaffold only — no robot-security feature is claimed as implemented.</p>
    </section><footer>Private deployment · Real and simulated telemetry must remain distinct</footer>
  </main>;
}
