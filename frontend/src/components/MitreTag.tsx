export default function MitreTag({
  tacticId,
  tactic,
  techniqueId,
  technique,
}: {
  tacticId: string | null;
  tactic: string | null;
  techniqueId: string | null;
  technique: string | null;
}) {
  if (!techniqueId) return <span className="muted small">Not mapped</span>;

  const url = `https://attack.mitre.org/techniques/${techniqueId.replace(".", "/")}/`;

  return (
    <div className="mitre">
      <span className="mitre-tactic" title={tacticId ?? undefined}>{tactic}</span>
      <a
        className="mitre-tech"
        href={url}
        target="_blank"
        rel="noopener noreferrer"
        title={technique ?? undefined}
      >
        {techniqueId}
      </a>
    </div>
  );
}
