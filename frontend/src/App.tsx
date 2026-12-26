import { lazy } from "react";
import { Navigate, Outlet, Route, Routes, useLocation, useParams } from "react-router";
import { Layout, Logo } from "./components/Layout";
import { Button, Empty, Loading } from "./components/ui";
import { useSession } from "./lib/session";
import { AuditPage } from "./pages/Audit";
import { AuthPage, ForgotPasswordPage } from "./pages/Auth";
import { EventsPage } from "./pages/Events";
import { FindingsPage } from "./pages/Findings";
import { IncidentPage, IncidentsPage } from "./pages/Incidents";
import { IngestionPage } from "./pages/Ingestion";
import { RulesPage } from "./pages/Rules";
import { SettingsPage } from "./pages/Settings";

// The chart library is large, so only the pages that draw charts load it.
const OverviewPage = lazy(() => import("./pages/Overview").then((m) => ({ default: m.OverviewPage })));
const DashboardPage = lazy(() => import("./pages/Dashboard").then((m) => ({ default: m.DashboardPage })));
const ModelsPage = lazy(() => import("./pages/Models").then((m) => ({ default: m.ModelsPage })));

function Message({ title, children }: { title: string; children?: React.ReactNode }) {
  return <main className="mx-auto flex min-h-dvh max-w-md flex-col items-center justify-center"><Logo /><Empty title={title}>{children}</Empty></main>;
}

function Home() {
  const { me } = useSession();
  const first = me!.memberships.flatMap((m) => m.workspaces)[0];
  if (first) return <Navigate to={`/w/${first.id}/overview`} replace />;
  return <Message title="You do not belong to an organization"><p>Ask an administrator for an invitation link.</p></Message>;
}

function WorkspaceGate() {
  const { wsId } = useParams();
  const { me } = useSession();
  const known = me!.memberships.some((m) => m.workspaces.some((w) => w.id === wsId));
  // The key resets page state when switching workspaces.
  return known ? <Layout key={wsId} /> : <NotFound />;
}

function NotFound() {
  return <Message title="Page not found"><p>It does not exist, or you do not have access to it.</p>
    <a href="/" className="font-medium link">Go to the overview</a></Message>;
}

function RequireSession() {
  const { status } = useSession();
  const { pathname, search } = useLocation();
  if (status === "unavailable") {
    return <Message title="Sentinel is unavailable"><p>The server did not answer.</p><Button onClick={() => location.reload()}>Try again</Button></Message>;
  }
  if (status === "loading") return <Loading />;
  if (status === "signed-out") return <Navigate to={`/login${pathname === "/" ? "" : `?next=${encodeURIComponent(pathname + search)}`}`} replace />;
  return <Outlet />;
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<AuthPage key="login" mode="login" />} />
      <Route path="/register" element={<AuthPage key="register" mode="register" />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route element={<RequireSession />}>
        <Route index element={<Home />} />
        <Route path="/w/:wsId" element={<WorkspaceGate />}>
          <Route index element={<Navigate to="overview" replace />} />
          <Route path="overview" element={<OverviewPage />} />
          <Route path="dashboard" element={<DashboardPage />} />
          <Route path="events" element={<EventsPage />} />
          <Route path="findings" element={<FindingsPage />} />
          <Route path="incidents" element={<IncidentsPage />} />
          <Route path="incidents/:incidentId" element={<IncidentPage />} />
          <Route path="ingestion" element={<IngestionPage />} />
          <Route path="rules" element={<RulesPage />} />
          <Route path="models" element={<ModelsPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="settings" element={<SettingsPage />} />
        </Route>
      </Route>
      <Route path="*" element={<NotFound />} />
    </Routes>
  );
}
