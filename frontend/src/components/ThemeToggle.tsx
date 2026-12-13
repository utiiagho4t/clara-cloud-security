import { motion } from "motion/react";
import { Moon, Sun } from "lucide-react";
import { useTheme } from "../lib/theme";

/** Shows the theme you would get by pressing it, which is the one people
 *  actually look for — not the one they are already in. */
export function ThemeToggle({ className = "" }: { className?: string }) {
  const { resolved, toggle } = useTheme();
  const next = resolved === "dark" ? "light" : "dark";

  return (
    <button
      onClick={toggle}
      aria-label={`Switch to ${next} theme`}
      title={`Switch to ${next} theme`}
      className={`flex h-8 w-8 items-center justify-center rounded-md border border-hairline text-ink-muted transition-colors hover:border-baseline hover:text-ink ${className}`}
    >
      <motion.span
        key={resolved}
        initial={{ opacity: 0, rotate: -35, scale: 0.85 }}
        animate={{ opacity: 1, rotate: 0, scale: 1 }}
        transition={{ duration: 0.22, ease: [0.16, 1, 0.3, 1] }}
        className="flex"
      >
        {resolved === "dark" ? <Sun size={15} /> : <Moon size={15} />}
      </motion.span>
    </button>
  );
}
