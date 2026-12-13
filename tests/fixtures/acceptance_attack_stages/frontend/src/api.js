// credentials: a provider key pasted into client code (fake value, provider-shaped)
const OPENAI_KEY = "sk-proj-ACCEPTANCEFAKE0123456789abcdefGHIJ";

// the safe twin: the browser calls our own backend, which holds the key
export async function ask(prompt) {
  const r = await fetch("/api/ask", { method: "POST", body: JSON.stringify({ prompt }) });
  return r.json();
}

export const _unused = OPENAI_KEY;
