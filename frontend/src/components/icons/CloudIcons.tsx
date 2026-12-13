// Minimal, distinct provider marks (not generic lucide Cloud icon repeated 3x).
export function AwsMark({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
      <rect width="24" height="24" rx="6" fill="var(--c-nav-bg-raised)" />
      <path d="M6.5 13.2c0 1.9 1.5 3.1 3.6 3.1 1.3 0 2.3-.4 3-1.1l-.5-1c-.6.5-1.3.8-2.3.8-1.3 0-2.2-.7-2.3-1.9h5.3v-.6c0-2.1-1.2-3.5-3.2-3.5-2 0-3.6 1.5-3.6 4.2Zm1.5-.7c.1-1.1.9-1.8 1.9-1.8 1.1 0 1.8.7 1.8 1.8H8Z" fill="#FF9900" />
      <path d="M17.5 16.1V9.5h-1.4v6.6h1.4Z" fill="#FF9900" />
      <path d="M6 18.4c2.8 1.9 7.9 2.4 11.8.4.3-.2 0-.5-.3-.4-3.5 1.4-7.9 1.1-10.9-.4-.3-.1-.5.2-.6.4Z" fill="#FF9900" />
      <path d="M17.8 17.6c.1-.4.3-1.1.1-1.4-.2-.2-1.1-.1-1.5 0-.1 0-.1.1 0 .2.4 0 1.2-.1 1.3.1.2.2 0 .9-.1 1.2 0 .1 0 .1.2-.1Z" fill="#FF9900" />
    </svg>
  );
}

export function AzureMark({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
      <rect width="24" height="24" rx="6" fill="var(--c-nav-bg-raised)" />
      <path d="M10.4 5.5h4.4L10 15.3l-4.7 1.4L10.4 5.5Z" fill="#3999E5" />
      <path d="M11.4 6.3 6 17l4.9 1.5 8.7-2.9-6-1.7 3-6.5-5.2-1.1Z" fill="#59B4E8" />
    </svg>
  );
}

export function GcpMark({ size = 22 }: { size?: number }) {
  // An original hexagon mark in GCP blue — deliberately not Google's logo.
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
      <rect width="24" height="24" rx="6" fill="var(--c-nav-bg-raised)" />
      <path d="M12 4.6 18.4 8.3v7.4L12 19.4l-6.4-3.7V8.3L12 4.6Z" stroke="#4C8BF5" strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M8.9 13.6a2.2 2.2 0 0 1 .5-4.3 3 3 0 0 1 5.6.9 1.7 1.7 0 0 1-.1 3.4H8.9Z" fill="#4C8BF5" />
    </svg>
  );
}

/** The right mark for a provider, so pages don't each repeat the choice. */
export function ProviderMark({ provider, size = 22 }: { provider: string; size?: number }) {
  if (provider === "aws") return <AwsMark size={size} />;
  if (provider === "gcp") return <GcpMark size={size} />;
  return <AzureMark size={size} />;
}
