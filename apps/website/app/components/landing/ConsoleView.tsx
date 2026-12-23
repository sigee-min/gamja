const PHONE = "(max-width: 480px)";
const ALT =
  "The gamja admin console on its status page, with example data. Nothing needs attention: 5 of 6 nodes are active and an operator took one out on purpose. The load of the last 15 minutes follows below.";

const file = (size: string, theme: string) => `/console/status-${size}-${theme}.avif`;

/**
 * Lazy pictures that CSS hides are never fetched, so only the one of the active theme loads, also after a stored choice.
 * CSS cannot tell before it has arrived, and an inline script waits for it too. This async one does not wait: it reads
 * the choice like the theme provider does and starts that one download at once.
 */
const PRELOAD = `(()=>{let t;try{t=localStorage.theme}catch{}
const m=q=>matchMedia(q).matches,s=m("${PHONE}")?"phone":"desktop",l=document.createElement("link");
if(t!=="dark"&&t!=="light")t=m("(prefers-color-scheme: dark)")?"dark":"light";
l.rel="preload";l.as="image";l.fetchPriority="high";
l.href="${file('"+s+"', '"+t+"')}";
document.head.append(l)})()`;

export function ConsoleView() {
  return (
    <figure className="console">
      <script async src={`data:text/javascript,${encodeURIComponent(PRELOAD)}`} />
      <div className="console-view">
        {["light", "dark"].map((theme) => (
          <picture key={theme} data-theme={theme}>
            <source media={PHONE} srcSet={file("phone", theme)} width={350} height={659} />
            <img src={file("desktop", theme)} width={1216} height={772} alt={ALT} loading="lazy" fetchPriority="high" />
          </picture>
        ))}
      </div>
      <figcaption>The status page of the admin console, with example data.</figcaption>
    </figure>
  );
}
