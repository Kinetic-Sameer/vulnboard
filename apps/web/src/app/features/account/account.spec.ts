import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed, type ComponentFixture } from '@angular/core/testing';
import { SessionService } from '../../services/session.service';
import { AccountPage } from './account';

describe('AccountPage', () => {
  let fixture: ComponentFixture<AccountPage>;
  let page: HTMLElement;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: SessionService, useValue: { user: () => null } },
      ],
    });
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(AccountPage);
    page = fixture.nativeElement;
  });

  async function load(canChangePassword: boolean): Promise<void> {
    TestBed.tick();
    http.expectOne('/api/auth/options').flush({ canChangePassword });
    await fixture.whenStable();
  }

  async function submit(...passwords: string[]): Promise<void> {
    page.querySelectorAll<HTMLInputElement>('input[type=password]').forEach((field, index) => {
      field.value = passwords[index]!;
      field.dispatchEvent(new Event('input'));
    });
    page.querySelector<HTMLButtonElement>('button[type=submit]')!.click();
    await fixture.whenStable();
  }

  it('has no form in the public demo', async () => {
    await load(false);
    expect(page.querySelector('form')).toBeNull();
    expect(page.textContent).toContain('cannot be changed in the public demo');
  });

  it.each([
    [['old', 'short', 'short'], 'at least 12 characters'],
    [['', 'a long new password', 'a long new password'], 'all three fields'],
    [['old', 'a long new password', 'another new password'], 'not the same'],
  ])('catches mistakes before asking the API', async (passwords, message) => {
    await load(true);
    await submit(...passwords);
    expect(page.querySelector('[role=alert]')!.textContent).toContain(message);
    http.expectNone('/api/auth/password');
  });

  it('says why the API refused, and then when it worked', async () => {
    const passwords = ['old', 'a long new password', 'a long new password'];
    await load(true);
    await submit(...passwords);
    http
      .expectOne('/api/auth/password')
      .flush(
        { error: 'This password has appeared in a data breach.' },
        { status: 422, statusText: '' },
      );
    await vi.waitFor(() => expect(page.textContent).toContain('data breach.'));

    await submit(...passwords);
    const call = http.expectOne('/api/auth/password');
    expect(call.request.body).toEqual({ currentPassword: 'old', newPassword: passwords[1] });
    call.flush(null);
    await vi.waitFor(() => expect(page.textContent).toContain('has been changed'));
    expect(page.querySelector<HTMLInputElement>('input[type=password]')!.value).toBe('');
  });
});
