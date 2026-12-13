import { Outlet, useLocation, Navigate } from "react-router-dom";
import { AnimatePresence, motion } from "motion/react";
import { Sidebar } from "./Sidebar";
import { AskClaraProvider } from "./AskClara";
import { useSession } from "../lib/session";
import { pageTransition } from "../lib/motion";

export default function AppShell() {
  const location = useLocation();
  const { user, connections } = useSession();

  // Guards, in journey order: an unauthenticated visitor meets the front door
  // rather than a bare sign-in form; an authenticated one with nothing
  // connected finishes onboarding first, rather than landing on a console full
  // of data they never connected.
  if (!user) return <Navigate to="/welcome" replace />;
  if (connections.length === 0) return <Navigate to="/connect" replace />;

  return (
    <AskClaraProvider>
      <div className="flex h-screen bg-surface">
        <Sidebar />
        <div className="flex-1 overflow-y-auto pb-24">
          <AnimatePresence mode="wait">
            <motion.div
              key={location.pathname}
              variants={pageTransition}
              initial="initial"
              animate="animate"
              exit="exit"
            >
              <Outlet />
            </motion.div>
          </AnimatePresence>
        </div>
      </div>
    </AskClaraProvider>
  );
}
