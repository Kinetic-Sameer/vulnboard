import { provideHttpClient } from '@angular/common/http';
import {
  HttpTestingController,
  provideHttpClientTesting,
  type TestRequest,
} from '@angular/common/http/testing';
import { TestBed, type ComponentFixture } from '@angular/core/testing';
import type { CveSearchResult, KevList, KevRanking } from '@vulnboard/contracts';
import { vi } from 'vitest';
import { IntelPage } from './intel';
import { SEARCH_DELAY_MS } from './intel-store';

const entry = (cve: string, ransomware = false) => ({
  cve,
  vendor: 'Acme',
  product: 'Router',
  name: `Acme Router flaw ${cve}`,
  description: 'Lets an attacker in.',
  requiredAction: 'Update.',
  dateAdded: '2026-12-29',
  dueDate: '2027-01-05',
  ransomware,
  cwes: [],
});
const fresh = { fetchedAt: new Date().toISOString(), stale: false };
const kevList = (over: Partial<KevList> = {}): KevList => ({
  ...fresh,
  catalogVersion: '2026.12.29',
  total: 1874,
  items: [entry('CVE-2026-0001', true), entry('CVE-2026-0002')],
  ...over,
});
const ranking = (count = 25, over: Partial<KevRanking> = {}): KevRanking => ({
  ...fresh,
  catalogVersion: '2026.12.29',
  epssMissing: false,
  items: Array.from({ length: count }, (_, i) => ({
    ...entry(`CVE-2026-1${String(i).padStart(3, '0')}`),
    epss: i === count - 1 ? null : { score: 0.9 - i / 100, percentile: 0.99, date: '2026-12-29' },
  })),
  ...over,
});
const found = (id: string, over: Partial<CveSearchResult> = {}): CveSearchResult => ({
  ...fresh,
  total: 1,
  items: [
    {
      id,
      description: `About ${id}`,
      published: '2026-12-01T10:00:00Z',
      score: { version: '3.1', score: 9.8, severity: 'critical' },
      cwes: [],
      kev: true,
    },
  ],
  ...over,
});

describe('Threat intel page', () => {
  let fixture: ComponentFixture<IntelPage>;
  let http: HttpTestingController;
  let page: HTMLElement;

  beforeEach(() => {
    vi.useFakeTimers();
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(IntelPage);
    fixture.detectChanges();
    page = fixture.nativeElement as HTMLElement;
  });
  afterEach(() => {
    http.verify();
    vi.useRealTimers();
  });

  const section = (heading: string) => page.querySelector(`[aria-labelledby="${heading}"]`)!;
  const answer = (request: TestRequest, body: object) => {
    request.flush(body);
    fixture.detectChanges();
  };
  const fail = (request: TestRequest, message = 'This source is not answering.') => {
    request.flush({ error: message }, { status: 503, statusText: 'Service Unavailable' });
    fixture.detectChanges();
  };
  const click = (button: Element | null) => {
    (button as HTMLButtonElement).click();
    fixture.detectChanges();
  };
  const settle = () => {
    answer(http.expectOne('/api/intel/kev'), kevList());
    answer(http.expectOne('/api/intel/kev/ranked'), ranking());
  };
  const type = (text: string) => {
    const box = page.querySelector('input')!;
    box.value = text;
    box.dispatchEvent(new Event('input'));
    fixture.detectChanges();
  };
  const pause = (ms = SEARCH_DELAY_MS) => {
    vi.advanceTimersByTime(ms);
    fixture.detectChanges();
  };
  const searches = () => http.match((r) => r.url === '/api/intel/cves');

  it('shows placeholders until each list arrives, on its own', () => {
    expect(section('kev-h').querySelectorAll('.skeleton')).toHaveLength(5);
    expect(section('kev-h').getAttribute('aria-busy')).toBe('true');

    answer(http.expectOne('/api/intel/kev'), kevList());
    expect(section('kev-h').querySelector('.skeleton')).toBeNull();
    expect(section('kev-h').getAttribute('aria-busy')).toBe('false');
    expect(section('ranked-h').querySelector('.skeleton')).not.toBeNull();
    http.expectOne('/api/intel/kev/ranked');
  });

  it('marks only the entries used by ransomware', () => {
    settle();
    const [first, second] = section('kev-h').querySelectorAll('li');
    expect(first!.textContent).toContain('Ransomware');
    expect(second!.textContent).not.toContain('Ransomware');
  });

  it('shows the top 20 of the ranking, then all of it', () => {
    settle();
    const rows = () => section('ranked-h').querySelectorAll('tbody tr');
    expect(rows()).toHaveLength(20);
    expect(rows()[0]!.textContent).toContain('90%');
    const button = section('ranked-h').querySelector('button')!;
    click(button);
    expect(rows()).toHaveLength(25);
    expect(rows()[24]!.textContent).toContain('No score');
    expect(button.getAttribute('aria-expanded')).toBe('true');
  });

  it('says what went wrong and can try again, without losing the other list', () => {
    fail(http.expectOne('/api/intel/kev'));
    answer(http.expectOne('/api/intel/kev/ranked'), ranking());
    expect(section('kev-h').querySelector('[role=alert]')!.textContent).toContain('not answering');
    expect(section('ranked-h').querySelectorAll('tbody tr')).toHaveLength(20);

    click(section('kev-h').querySelector('button'));
    answer(http.expectOne('/api/intel/kev'), kevList());
    expect(section('kev-h').querySelectorAll('li')).toHaveLength(2);
  });

  it('says when a copy is old, scores are missing or a list is empty', () => {
    const old = new Date(Date.now() - 7_200_000).toISOString();
    answer(http.expectOne('/api/intel/kev'), kevList({ stale: true, fetchedAt: old, items: [] }));
    answer(http.expectOne('/api/intel/kev/ranked'), ranking(0, { epssMissing: true }));
    expect(section('kev-h').textContent).toContain('2 hours ago');
    expect(section('kev-h').textContent).toContain('The catalogue is empty');
    expect(section('ranked-h').textContent).toContain('some scores are missing');
    expect(section('ranked-h').textContent).toContain('Nothing to rank');
  });

  describe('search', () => {
    beforeEach(settle);

    it('waits for 3 characters and for the typing to stop', () => {
      type('op');
      pause();
      expect(searches()).toHaveLength(0);

      type('open');
      pause(SEARCH_DELAY_MS - 1);
      type('openssl');
      pause(SEARCH_DELAY_MS - 1);
      expect(searches()).toHaveLength(0);
      pause(1);
      const [request, ...rest] = searches();
      expect(rest).toHaveLength(0);
      expect(request!.request.params.get('q')).toBe('openssl');
      answer(request!, found('CVE-2026-9000', { total: 739 }));
      expect(section('search-h').textContent).toContain('The newest 1 of 739 matches');
      expect(section('search-h').textContent).toContain('Exploited');
      expect(section('search-h').querySelector('[role=status]')!.textContent).toContain('739');
    });

    it('cancels a slow search as soon as the text changes', () => {
      type('first');
      pause();
      const [slow] = searches();
      type('second');
      expect(slow!.cancelled).toBe(true);
      pause();
      const [newer] = searches();
      answer(newer!, found('CVE-2026-2222'));
      expect(section('search-h').textContent).toContain('CVE-2026-2222');
    });

    it('clears the results when the text gets too short', () => {
      type('openssl');
      pause();
      answer(searches()[0]!, found('CVE-2026-9000'));
      type('');
      expect(section('search-h').querySelector('.list')).toBeNull();
    });

    it('does not repeat a search for the same words, but Enter always asks', () => {
      type('openssl');
      pause();
      answer(searches()[0]!, found('CVE-2026-9000'));
      type('openssl ');
      pause();
      expect(searches()).toHaveLength(0);

      page.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
      expect(searches()).toHaveLength(1);
    });

    it('can try again after a failure, and still searches afterwards', () => {
      type('openssl');
      pause();
      fail(searches()[0]!, 'Too many searches. Try again in a minute.');
      const alert = section('search-h').querySelector('[role=alert]')!;
      expect(alert.textContent).toContain('Too many searches');
      click(alert.querySelector('button'));
      answer(searches()[0]!, { ...fresh, total: 0, items: [] });
      expect(section('search-h').textContent).toContain('No CVE matches');
      type('nginx');
      pause();
      expect(searches()).toHaveLength(1);
    });
  });
});
