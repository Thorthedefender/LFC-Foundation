import test from 'node:test';
import assert from 'node:assert/strict';
import { WebView, navigation } from '../../js/lfc-presentation/navigation.mjs';
import { renderShell } from '../../js/lfc-presentation/render.mjs';
test('separate public and staff realm, no external path or unauthorized route', () => {
  const view = new WebView('public');
  assert.equal(view.navigate('staff'), false);
  assert.equal(view.navigate('https://outside.invalid'), false);
  assert.equal(view.navigate('schedule'), true);
  assert.deepEqual(navigation('staff'), []);
  assert.throws(() => new WebView('attendee-invalid'));
});
test('staff availability is revoked before suspension or disconnection', () => {
  const view = new WebView('staff');
  assert.equal(view.navigate('operations'), false);
  view.setAvailability(true); assert.equal(view.navigate('operations'), true);
  view.suspend(); assert.equal(view.snapshot().route, null);
  view.resume(); assert.equal(view.navigate('operations'), false);
  view.setAvailability(true); view.navigate('operations'); view.setAvailability(false);
  assert.equal(view.snapshot().route, null);
  view.close(); assert.equal(view.navigate('staff'), false);
  assert.throws(() => view.setAvailability(true));
});
test('semantic document shell escapes heading, marks current and offers skip link', () => {
  const view = new WebView('public'); view.navigate('schedule');
  const markup = renderShell(view, '<script>alert("x")</script>');
  assert.match(markup, /href="#main"/);
  assert.match(markup, /<nav aria-label="Primary">/);
  assert.match(markup, /href="\/schedule" aria-current="page"/);
  assert.match(markup, /<main id="main" tabindex="-1">/);
  assert.match(markup, /<h1>&lt;script&gt;alert\(&quot;x&quot;\)&lt;\/script&gt;<\/h1>/);
  assert.match(markup, /role="status"/);
  assert.doesNotMatch(markup, /<script>|\/staff/);
});
test('unavailable staff shell never renders caller heading or protected links', () => {
  const view = new WebView('staff');
  const html = renderShell(view, 'SYNTHETIC-PROTECTED');
  assert.match(html, /Workspace unavailable/);
  assert.doesNotMatch(html, /SYNTHETIC-PROTECTED|\/staff/);
});
