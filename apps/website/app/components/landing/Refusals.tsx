import Link from "next/link";

const REFUSALS = [
  ["Two of three controllers are down", "New services and topology changes get a 503. Reads and writes go on.", "Architecture", "/docs/architecture/"],
  ["Someone asks for a branch of another tenant", "The request is denied.", "Branching", "/docs/branching-time-travel/"],
  ["A write targets a view of the past", "The write is rejected. Historical views are read-only.", "Branching", "/docs/branching-time-travel/"],
  ["A role says nothing about a container repository", "No pull and no push, until a policy grants it.", "S3 and mounts", "/docs/s3-gpu-mount/"],
  ["A locked snapshot has not expired yet", "It stays. Clean-up cannot remove it before its date.", "Security", "/docs/security-ransomware/"],
  ["The AI reviewer has no key, or is less than 85% sure", "The action waits until a person approves it.", "Security", "/docs/security-ransomware/"],
  ["A disk has not been set up", "gamja does not format it on start. That is a command you run yourself.", "Install", "/docs/quickstart/"],
] as const;

export function Refusals() {
  return (
    <section className="refusals" aria-labelledby="refusals-title">
      <div className="section wrap">
        <h2 id="refusals-title">What fails closed</h2>
        <table>
          <thead>
            <tr><th scope="col">If this happens</th><th scope="col">gamja does this</th><th scope="col">Source</th></tr>
          </thead>
          <tbody>
            {REFUSALS.map(([situation, answer, source, href]) => (
              <tr key={situation}>
                <th scope="row">{situation}</th>
                <td>{answer}</td>
                <td><Link href={href} prefetch={false} aria-label={`${source}: ${situation}`}>{source}</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
