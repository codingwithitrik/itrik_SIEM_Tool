// The API sends UTC timestamps; treat a missing timezone as UTC.
export function parseDate(value: string): Date {
  const hasZone = /([zZ]|[+-]\d{2}:?\d{2})$/.test(value);
  return new Date(hasZone ? value : `${value}Z`);
}

export function formatDateTime(value: string): string {
  return parseDate(value).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatHour(value: string): string {
  return parseDate(value).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function timeAgo(value: string): string {
  const seconds = Math.max(0, Math.floor((Date.now() - parseDate(value).getTime()) / 1000));
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  return `${Math.floor(hours / 24)} d ago`;
}

export function statusLabel(status: string): string {
  return status.replace(/_/g, " ");
}

export function dueLabel(due: string, overdue: boolean): string {
  const ms = parseDate(due).getTime() - Date.now();
  const hours = Math.round(Math.abs(ms) / 3600000);
  const span = hours >= 48 ? `${Math.round(hours / 24)} d` : hours >= 1 ? `${hours} h` : "<1 h";
  return overdue || ms < 0 ? `${span} overdue` : `due in ${span}`;
}
