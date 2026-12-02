
import type { ReactNode } from "react";

interface PageProps {
  title: string;
  sub: string;
  /** Optional editorial standfirst shown under the title. */
  lede?: string;
  children?: ReactNode;
}

export function Page({ title, sub, lede, children }: PageProps) {
  return (
    <div className="page">
      <div className="page-heading">
        <small>{sub}</small>
        <h1>{title}</h1>
        {lede && <p className="page-lede">{lede}</p>}
      </div>

      <div className="page-content">{children}</div>
    </div>
  );
}
