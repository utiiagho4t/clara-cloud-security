import {
  Gauge, ShieldAlert, GitCompare, Users, Wrench, History,
  ClipboardCheck, ScrollText, FileBarChart, Cloud, Settings as SettingsIcon,
} from "lucide-react";

export interface NavItem {
  to: string;
  label: string;
  icon: typeof Gauge;
  group: string;
}

/*
  Information architecture per the CLARA blueprint: five surfaces, each one a
  step in the analyst's journey rather than a feature bucket.

    Command Center  — what is on fire right now
    Investigate     — why, and how far it reaches
    Act             — do something about it, with a human approving
    Prove           — show that it was handled
    Settings        — the plumbing

  Ask CLARA is deliberately absent from this list. It is a persistent panel
  available on every surface (see components/AskClara.tsx), not a destination.
*/
export const NAV_ITEMS: NavItem[] = [
  { to: "/", label: "Command Center", icon: Gauge, group: "" },

  { to: "/investigate", label: "Findings", icon: ShieldAlert, group: "Investigate" },
  { to: "/investigate/policies", label: "Policy comparison", icon: GitCompare, group: "Investigate" },
  { to: "/investigate/identities", label: "Identities", icon: Users, group: "Investigate" },

  { to: "/act", label: "Remediation queue", icon: Wrench, group: "Act" },
  { to: "/act/history", label: "Execution history", icon: History, group: "Act" },

  { to: "/prove", label: "Compliance", icon: ClipboardCheck, group: "Prove" },
  { to: "/prove/audit", label: "Audit trail", icon: ScrollText, group: "Prove" },
  { to: "/prove/reports", label: "Reports", icon: FileBarChart, group: "Prove" },

  { to: "/settings/connections", label: "Cloud connections", icon: Cloud, group: "Settings" },
  { to: "/settings", label: "Organisation", icon: SettingsIcon, group: "Settings" },
];
