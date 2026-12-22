import { WebView } from './navigation.mjs';
const escape = value => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');
export function renderShell(view, heading) {
  if (!(view instanceof WebView) || typeof heading !== 'string' || heading.length > 200)
    throw new TypeError('Invalid view or heading');
  const state = view.snapshot();
  const current = state.routes.find(r => r.id === state.route);
  const title = current ? heading : state.state === 'active' ? 'Workspace unavailable' : 'View inactive';
  const links = state.routes.map(r => '<li><a href="' + escape(r.path) + '"' +
    (r.id === state.route ? ' aria-current="page"' : '') + '>' + escape(r.label) + '</a></li>').join('');
  const status = current ? 'Ready' : 'Unavailable';
  // Never render domain content in this shell; only LFC-owned route metadata and caller heading.
  return '<a href="#main">Skip to content</a><nav aria-label="Primary"><ul>' + links +
    '</ul></nav><main id="main" tabindex="-1"><h1>' + escape(title) +
    '</h1><p role="status">' + status + '</p></main>';
}
