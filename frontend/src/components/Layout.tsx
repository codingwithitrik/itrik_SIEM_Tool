import { Activity, BellRing, LogOut, PlusCircle, ScrollText, ShieldCheck, Sparkles, Target, Ticket, Users } from "lucide-react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useAuth } from "../auth";

const links = [
  { to: "/", label: "Overview", icon: Activity, end: true },
  { to: "/alerts", label: "Alerts", icon: BellRing, end: true },
  { to: "/alerts/new", label: "Create alert", icon: PlusCircle, end: true },
  { to: "/tickets", label: "Tickets", icon: Ticket, end: false },
  { to: "/events", label: "Events", icon: ScrollText, end: false },
  { to: "/rules", label: "Detection rules", icon: ShieldCheck, end: false },
  { to: "/mitre", label: "MITRE ATT&CK", icon: Target, end: false },
  { to: "/users", label: "Users & Audit", icon: Users, end: false },
  { to: "/ai", label: "AI Assistant", icon: Sparkles, end: false },
];

export default function Layout() {
  const { user, signOut } = useAuth();
  const navigate = useNavigate();

  function handleSignOut() {
    signOut();
    navigate("/login", { replace: true });
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden="true">
            <path
              d="M16 5l9 3.5v7c0 5.2-3.7 9.2-9 11.5-5.3-2.3-9-6.3-9-11.5v-7z"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.2"
              strokeLinejoin="round"
            />
          </svg>
          <span>SOC Central</span>
        </div>

        <nav className="nav" aria-label="Main">
          {links.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) => (isActive ? "nav-link active" : "nav-link")}
            >
              <Icon size={18} aria-hidden="true" />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="account">
          <div className="account-name">{user?.full_name}</div>
          <div className="account-role">{user?.role.replace("_", " ")}</div>
          <button className="btn ghost" onClick={handleSignOut}>
            <LogOut size={16} aria-hidden="true" />
            Sign out
          </button>
        </div>
      </aside>

      <main className="content">
        <Outlet />
      </main>
    </div>
  );
}
