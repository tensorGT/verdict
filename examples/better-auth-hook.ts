// Thin Better Auth adapter (zero coupling to Better Auth internals).
export async function verdictBeforeSignupHook(ctx: {
  body: { email?: string; verdictRequestId?: string };
}) {
  const requestId = ctx.body.verdictRequestId;
  if (!requestId) return;

  const res = await fetch(`http://localhost:8080/v1/events/${requestId}/verify`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": process.env.VERDICT_SECRET_KEY || "sk_dev_secret",
    },
    body: JSON.stringify({
      email: ctx.body.email,
      action: "trial_claim",
    }),
  });

  if (!res.ok) return; // Fail-open on network/availability issues
  const data = await res.json();
  if (data.decision?.verdict === "block") {
    throw new Error("Signup blocked due to high abuse risk.");
  }
}
