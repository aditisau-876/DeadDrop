import logoImage from "../assets/deaddrop-mark.webp";

type DeadDropLogoProps = {
  size?: "compact" | "large";
  showWordmark?: boolean;
  caption?: string;
  className?: string;
};

/** Shared DeadDrop red-and-black brand artwork. */
export function DeadDropLogo({
  size = "compact",
  showWordmark = false,
  caption = "RECOVERY PROTOCOL",
  className = "",
}: DeadDropLogoProps) {
  return (
    <span className={`dd-logo dd-logo-${size} ${className}`.trim()}>
      <img className="dd-logo-symbol" src={logoImage} alt="DeadDrop secure recovery emblem" />
      {showWordmark && (
        <span className="dd-logo-wordwrap">
          <span className="dd-logo-word">DeadDrop</span>
          {caption && <span className="dd-logo-caption">{caption}</span>}
        </span>
      )}
    </span>
  );
}
