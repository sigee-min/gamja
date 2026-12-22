"use client";

import { useRef, useState } from "react";

export function CopyButton({ text, failure }: { text: string; failure: string }) {
  const request = useRef(0);
  const [status, setStatus] = useState("Copy");

  async function copy() {
    const id = ++request.current;
    setStatus("Copying…");
    try {
      await navigator.clipboard.writeText(text);
      if (request.current === id) setStatus("Copied");
    } catch {
      if (request.current === id) setStatus(failure);
    }
  }

  return (
    <button type="button" className="copy" onClick={copy}>
      <span aria-live="polite">{status}</span>
    </button>
  );
}
