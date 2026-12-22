// Presentation only: providers must independently authenticate and authorize.
const routes = Object.freeze({
  home: Object.freeze({ path: '/', label: 'Home', staff: false }),
  schedule: Object.freeze({ path: '/schedule', label: 'Schedule', staff: false }),
  staff: Object.freeze({ path: '/staff', label: 'Staff workspace', staff: true }),
  operations: Object.freeze({ path: '/staff/operations', label: 'Operations', staff: true }),
});
export function navigation(realm, staffAvailable = false) {
  if (!['public', 'staff'].includes(realm) || typeof staffAvailable !== 'boolean')
    throw new TypeError('Invalid presentation context');
  return Object.entries(routes).filter(([, route]) => route.staff === (realm === 'staff') &&
    (!route.staff || staffAvailable)).map(([id, route]) => Object.freeze({ id, ...route }));
}
export class WebView {
  #realm; #available = false; #route = null; #state = 'active';
  constructor(realm) { navigation(realm); this.#realm = realm; this.#reset(); }
  #reset() { this.#route = navigation(this.#realm, this.#available)[0]?.id ?? null; }
  setAvailability(value) {
    if (typeof value !== 'boolean') throw new TypeError('Invalid availability');
    if (this.#state === 'closed') throw new Error('Closed view');
    this.#available = value && this.#state === 'active';
    if (!navigation(this.#realm, this.#available).some(r => r.id === this.#route)) this.#reset();
  }
  navigate(id) {
    if (this.#state !== 'active' || !navigation(this.#realm, this.#available).some(r => r.id === id))
      return false;
    this.#route = id; return true;
  }
  suspend() {
    if (this.#state !== 'active') throw new Error('View not active');
    this.#state = 'suspended'; this.#available = false; this.#reset();
  }
  resume() {
    if (this.#state !== 'suspended') throw new Error('View not suspended');
    this.#state = 'active';
  }
  close() { this.#state = 'closed'; this.#available = false; this.#route = null; }
  snapshot() {
    return Object.freeze({
      state: this.#state, realm: this.#realm,
      route: this.#state === 'active' ? this.#route : null,
      routes: Object.freeze(this.#state === 'active' ? navigation(this.#realm, this.#available) : []),
      available: this.#available,
    });
  }
}
