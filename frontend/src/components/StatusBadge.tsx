import { statusLabel } from "../format";

export default function StatusBadge({ status }: { status: string }) {
  return <span className={`badge st-${status}`}>{statusLabel(status)}</span>;
}
