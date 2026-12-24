import React from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

function App() {
  return (
    <main className="shell">
      <section className="panel" aria-labelledby="brand">
        <div className="mark" aria-hidden="true">H</div>
        <p className="eyebrow">A PRIVATE SPACE FOR TWO</p>
        <h1 id="brand">HAVEN</h1>
        <p className="description">Thoughtful communication. Privacy by design.</p>
        <div className="status"><span className="dot" /> Foundation preview</div>
        <p className="notice">M0 preview only. Authentication and end-to-end encryption are not implemented yet.</p>
      </section>
      <footer>HAVEN · PROJECT FOUNDATION · 0.1.0</footer>
    </main>
  );
}

createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>);
