import { Navigate, Outlet, Route, Routes } from "react-router-dom";
import { useAuth } from "./auth";
import Layout from "./components/Layout";
import AiAssistant from "./pages/AiAssistant";
import Alerts from "./pages/Alerts";
import CreateAlert from "./pages/CreateAlert";
import Dashboard from "./pages/Dashboard";
import Events from "./pages/Events";
import Login from "./pages/Login";
import MitreMatrix from "./pages/MitreMatrix";
import Rules from "./pages/Rules";
import TicketDetail from "./pages/TicketDetail";
import Tickets from "./pages/Tickets";
import UsersAudit from "./pages/UsersAudit";

function RequireAuth() {
  const { user, loading } = useAuth();

  if (loading) return <div className="splash">Loading…</div>;
  if (!user) return <Navigate to="/login" replace />;

  return <Outlet />;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<RequireAuth />}>
        <Route element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="alerts/new" element={<CreateAlert />} />
          <Route path="events" element={<Events />} />
          <Route path="rules" element={<Rules />} />
          <Route path="mitre" element={<MitreMatrix />} />
          <Route path="tickets" element={<Tickets />} />
          <Route path="tickets/:id" element={<TicketDetail />} />
          <Route path="users" element={<UsersAudit />} />
          <Route path="ai" element={<AiAssistant />} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
