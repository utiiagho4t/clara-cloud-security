import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { motion } from "motion/react";
import { LogOut } from "lucide-react";
import { LogoMark } from "./Logo";
import { Button } from "./Button";
import { NAV_ITEMS } from "../lib/nav";
import { useSession } from "../lib/session";

function groupItems() {
  const groups: Record<string, typeof NAV_ITEMS> = {};
  for (const item of NAV_ITEMS) {
    (groups[item.group] ??= []).push(item);
  }
  return groups;
}

export function Sidebar() {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, signOut } = useSession();
  const groups = groupItems();

  const initials = (user?.full_name ?? "A")
    .split(" ")
    .map((p) => p[0])
    .join("")
    .slice(0, 2);

  return (
    <aside className="flex h-screen w-64 shrink-0 flex-col border-r border-nav-border bg-nav-bg text-nav-ink">
      <div className="flex items-center gap-2.5 px-5 py-5">
        <LogoMark size={28} />
        <div>
          <div className="font-display text-sm font-semibold leading-none tracking-tight">CLARA</div>
          <div className="mt-1 text-[10px] uppercase tracking-wider text-nav-ink-muted">Multi-cloud security</div>
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 pb-4">
        {Object.entries(groups).map(([group, items]) => (
          <div key={group || "primary"} className="mb-1 mt-4 first:mt-1">
            {group && (
              <div className="px-3 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-nav-ink-muted/70">
                {group}
              </div>
            )}
            <div className="flex flex-col gap-0.5">
              {items.map((item) => {
                const isActive = location.pathname === item.to;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    className="relative flex items-center gap-2.5 rounded-lg px-3 py-2 text-[13px] font-medium transition-colors"
                  >
                    {isActive && (
                      <motion.span
                        layoutId="nav-active-pill"
                        className="absolute inset-0 rounded-md bg-nav-bg-raised"
                        transition={{ type: "spring", stiffness: 500, damping: 40 }}
                      />
                    )}
                    {isActive && (
                      <motion.span
                        layoutId="nav-active-rail"
                        className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-full bg-brand-500"
                        transition={{ type: "spring", stiffness: 500, damping: 40 }}
                      />
                    )}
                    <item.icon
                      size={16}
                      strokeWidth={1.9}
                      className={`relative z-10 shrink-0 transition-colors ${
                        isActive ? "text-nav-ink" : "text-nav-ink-muted"
                      }`}
                    />
                    <span className={`relative z-10 truncate transition-colors ${isActive ? "text-nav-ink" : "text-nav-ink-muted"}`}>
                      {item.label}
                    </span>
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-nav-border px-4 py-3.5">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-overlay text-xs font-semibold text-ink">
            {initials}
          </div>
          <div className="min-w-0 flex-1">
            <div className="truncate text-[13px] font-medium text-nav-ink">{user?.full_name}</div>
            <div className="truncate text-[11px] text-nav-ink-muted">{user?.email}</div>
          </div>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => { signOut(); navigate("/welcome", { replace: true }); }}
            aria-label="Sign out"
            className="!h-7 !w-7 !px-0 text-nav-ink-muted hover:text-nav-ink"
          >
            <LogOut size={14} />
          </Button>
        </div>
      </div>
    </aside>
  );
}
