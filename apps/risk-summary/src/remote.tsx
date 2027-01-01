import { createRoot } from 'react-dom/client';
import type { MountFn, RiskSummaryProps } from '@vulnboard/contracts';
import { RiskSummaryPanel } from './RiskSummaryPanel';
import styles from './panel.css?inline';

/**
 * Attaches the panel's CSS where the panel lives. Inside a shadow root we use a
 * constructable stylesheet: it needs no CSP nonce, because the host's strict
 * style-src would block an injected <style> tag. Outside one (hosts that do not
 * use shadow DOM) we fall back to a plain <style> element.
 */
function attachStyles(element: HTMLElement): () => void {
  const root = element.getRootNode();
  if (root instanceof ShadowRoot && 'adoptedStyleSheets' in root) {
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(styles);
    root.adoptedStyleSheets = [...root.adoptedStyleSheets, sheet];
    return () => {
      root.adoptedStyleSheets = root.adoptedStyleSheets.filter((attached) => attached !== sheet);
    };
  }
  const style = document.createElement('style');
  style.textContent = styles;
  element.before(style);
  return () => style.remove();
}

/**
 * Entry point for any host. VulnBoard's Angular app mounts this inside a
 * shadow root; Panelverse can mount it the same way with the same contract.
 */
export const mount: MountFn<RiskSummaryProps> = (element, props) => {
  const detachStyles = attachStyles(element);

  const root = createRoot(element);
  root.render(<RiskSummaryPanel {...props} />);

  return {
    update(next) {
      root.render(<RiskSummaryPanel {...next} />);
    },
    unmount() {
      root.unmount();
      detachStyles();
    },
  };
};
