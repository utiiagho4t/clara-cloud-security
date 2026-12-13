import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { MotionConfig } from "motion/react";
import type { ReactNode } from "react";
import AppShell from "./components/AppShell";
import { SessionProvider, useSession } from "./lib/session";
import { ThemeProvider } from "./lib/theme";
import Login from "./pages/Login";
import ConnectCloud from "./pages/ConnectCloud";
import Scanning from "./pages/Scanning";
import CommandCenter from "./pages/CommandCenter";
import Investigate from "./pages/Investigate";
import PolicyManagement from "./pages/PolicyManagement";
import RBAC from "./pages/RBAC";
import Connections from "./pages/Connections";
import Act from "./pages/Act";
import Compliance from "./pages/Compliance";
import AuditTrail from "./pages/AuditTrail";
import ExecutionHistory from "./pages/ExecutionHistory";
import Landing from "./pages/Landing";
import Reports from "./pages/Reports";
import Organisation from "./pages/Organisation";

/** Onboarding screens need a signed-in user but not a connected account. */
function RequireAuth({ children }: { children: ReactNode }) {
  const { user } = useSession();
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

export default function App() {
  return (
    /*
      reducedMotion="user" is not decoration.

      index.css has a prefers-reduced-motion block, but that only disables CSS
      animations and transitions — it has no effect on anything driven by
      JavaScript, which is most of the motion in this app. Someone who turns
      motion down at the OS level was still getting every reveal, every page
      transition and every counter. This one prop makes the whole tree honour
      the setting: transforms and opacity fades collapse to instant, while
      colour and layout changes still animate, which is what the setting
      actually asks for.
    */
    <MotionConfig reducedMotion="user">
    <ThemeProvider>
      <SessionProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/welcome" element={<Landing />} />
          <Route path="/login" element={<Login />} />
          <Route path="/connect" element={<RequireAuth><ConnectCloud /></RequireAuth>} />
          <Route path="/scanning" element={<RequireAuth><Scanning /></RequireAuth>} />

          <Route path="/" element={<AppShell />}>
            <Route index element={<CommandCenter />} />

            <Route path="investigate" element={<Investigate />} />
            <Route path="investigate/policies" element={<PolicyManagement />} />
            <Route path="investigate/identities" element={<RBAC />} />

            <Route path="act" element={<Act />} />
            <Route path="act/history" element={<ExecutionHistory />} />

            <Route path="prove" element={<Compliance />} />
            <Route path="prove/audit" element={<AuditTrail />} />
            <Route path="prove/reports" element={<Reports />} />

            <Route path="settings/connections" element={<Connections />} />
            <Route path="settings" element={<Organisation />} />
          </Route>

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
      </SessionProvider>
    </ThemeProvider>
    </MotionConfig>
  );
}
