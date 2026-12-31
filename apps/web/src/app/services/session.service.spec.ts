import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { SessionService } from './session.service';

describe('SessionService', () => {
  let session: SessionService;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting()],
    });
    session = TestBed.inject(SessionService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('asks the API who is signed in only once, however many guards ask', async () => {
    const first = session.restore();
    const second = session.restore();
    http.expectOne('/api/auth/me').flush({ id: '1', email: 't@x', name: 'Tara', role: 'triager' });
    expect(await first).toEqual(await second);
    expect(session.signedIn()).toBe(true);
  });

  it('ranks roles: a triager can do viewer things but not admin things', async () => {
    const restored = session.restore();
    http.expectOne('/api/auth/me').flush({ id: '1', email: 't@x', name: 'Tara', role: 'triager' });
    await restored;
    expect(session.can('viewer')).toBe(true);
    expect(session.can('triager')).toBe(true);
    expect(session.can('admin')).toBe(false);
  });

  it('treats a failed check as signed out', async () => {
    const restored = session.restore();
    http
      .expectOne('/api/auth/me')
      .flush({ error: 'Please sign in' }, { status: 401, statusText: 'Unauthorized' });
    expect(await restored).toBeNull();
    expect(session.signedIn()).toBe(false);
  });
});
