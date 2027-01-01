import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed, type ComponentFixture } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ProjectsService } from '../../services/projects.service';
import { SessionService } from '../../services/session.service';
import { makeFinding, NOTHING_KNOWN } from '../../testing/findings';
import { BoardPage } from './board';

describe('BoardPage', () => {
  let fixture: ComponentFixture<BoardPage>;
  let page: HTMLElement;
  let http: HttpTestingController;

  const cards = [
    makeFinding({ id: 'quiet', title: 'Quiet' }),
    makeFinding({
      id: 'exploited',
      title: 'Exploited one',
      exploitability: { ...NOTHING_KNOWN, exploited: true },
    }),
  ];

  const titles = () => [...page.querySelectorAll('.title')].map((title) => title.textContent);

  /** Answers the request for cards, and returns the sort it asked for. */
  async function answerFindings(): Promise<string | null> {
    TestBed.tick();
    const call = http.expectOne((request) => request.url === '/api/findings');
    call.flush({ items: cards, total: cards.length, page: 1, pageSize: 200 });
    await fixture.whenStable();
    return call.request.params.get('sort');
  }

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: SessionService, useValue: { can: () => false } },
        { provide: ProjectsService, useValue: { current: () => ({ id: 'project-1' }) } },
      ],
    });
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(BoardPage);
    page = fixture.nativeElement;
  });

  it('can show only the exploited cards', async () => {
    await answerFindings();
    expect(titles()).toEqual(['Quiet', 'Exploited one']);
    page.querySelector<HTMLInputElement>('input[type=checkbox]')!.click();
    await fixture.whenStable();
    expect(titles()).toEqual(['Exploited one']);
  });

  it('asks the API for the order the user picked', async () => {
    expect(await answerFindings()).toBe('severity');
    const sort = page.querySelector<HTMLSelectElement>('.sort select')!;
    sort.value = 'exploitability';
    sort.dispatchEvent(new Event('change'));
    expect(await answerFindings()).toBe('exploitability');
  });
});
