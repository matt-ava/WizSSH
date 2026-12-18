import { useId } from "react";

interface WizSshLogoProps {
  /** Compact variant renders cleanly at 20-28px header slots; badge renders the 64px welcome icon. */
  variant?: "compact" | "badge";
  className?: string;
}

/**
 * Obsidian Crystal Hat mark for WizSSH — faceted bent-tip wizard hat
 * in deep violet tones with crisp geometry and zero neon blur filters.
 */
export function WizSshLogo({
  variant = "compact",
  className = "h-7 w-7",
}: WizSshLogoProps) {
  const uid = useId().replace(/:/g, "");
  const gradTile = `sw-ob-tile-${uid}`;
  const isCompact = variant === "compact";

  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient
          id={gradTile}
          x1="6"
          y1="6"
          x2="58"
          y2="58"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#150e24" />
          <stop offset="100%" stopColor="#09070f" />
        </linearGradient>
      </defs>
      <rect
        x="4"
        y="4"
        width="56"
        height="56"
        rx="15"
        fill={`url(#${gradTile})`}
        stroke="#6d28d9"
        strokeWidth={isCompact ? "2" : "1.5"}
      />
      <polygon
        points="10,45 20,40.5 44,40.5 54,45 32,49.5"
        fill="#4c1d95"
        stroke="#a78bfa"
        strokeWidth={isCompact ? "1.3" : "1.1"}
        strokeLinejoin="round"
      />
      <polygon points="18,41.5 23.5,24 31.5,31.5 31,42" fill="#8b5cf6" />
      <polygon points="23.5,24 35,12.5 36.5,22 31.5,31.5" fill="#c4b5fd" />
      <polygon points="35,12.5 48.5,16.5 36.5,22" fill="#ddd6fe" />
      <polygon points="36.5,22 40.5,31.5 31.5,31.5" fill="#6d28d9" />
      <polygon points="31.5,31.5 40.5,31.5 46,41.5 31,42" fill="#3b0764" />
      <polygon
        points="18.8,37.8 45.2,37.8 46.2,41.2 17.8,41.2"
        fill="#a855f7"
        fillOpacity="0.88"
      />
      <path
        d="M18 41.5L23.5 24L35 12.5L48.5 16.5L36.5 22L40.5 31.5L46 41.5"
        stroke="#ede9fe"
        strokeOpacity={isCompact ? "0.45" : "0.55"}
        strokeWidth="1.1"
        strokeLinejoin="round"
      />
    </svg>
  );
}
