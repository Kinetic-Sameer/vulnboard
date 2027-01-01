import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed, type ComponentFixture } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { ProjectsService } from '../../services/projects.service';
import { SessionService } from '../../services/session.service';
import { ImportScanPage } from './import-scan';

describe('ImportScanPage', () => {
  let fixture: ComponentFixture<ImportScanPage>;
  let page: HTMLElement;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: SessionService, useValue: { can: () => true, signedIn: () => false } },
        {
          provide: ProjectsService,
          useValue: { current: () => ({ id: 'project-1' }), list: { reload: () => undefined } },
        },
      ],
    });
    fixture = TestBed.createComponent(ImportScanPage);
    page = fixture.nativeElement;
  });

  async function dropReport(report: object): Promise<HTMLSelectElement> {
    await fixture.whenStable();
    const files = [new File([JSON.stringify(report)], 'report.json')];
    page
      .querySelector('.drop')!
      .dispatchEvent(Object.assign(new Event('drop'), { dataTransfer: { files } }));
    await vi.waitFor(() => expect(page.querySelector('select')).not.toBeNull());
    return page.querySelector('select')!;
  }

  it('shows the scanner it recognised', async () => {
    const select = await dropReport({ SchemaVersion: 2, Results: [] });
    expect(select.value).toBe('trivy');
  });

  it('asks for the scanner when it does not recognise the report', async () => {
    const select = await dropReport({ anything: true });
    expect(select.selectedOptions[0]!.textContent).toContain('Choose the tool');
  });

  it('says what leaves the server before a lockfile is imported, and what was checked after', async () => {
    const select = await dropReport({ lockfileVersion: 3, packages: {} });
    expect(select.value).toBe('osv');
    expect(page.textContent).toContain('checked with OSV.dev');

    page.querySelector<HTMLButtonElement>('button.primary')!.click();
    const counts = { parsed: 2, created: 2, updated: 0, reopened: 0 };
    TestBed.inject(HttpTestingController)
      .expectOne('/api/projects/project-1/scans')
      .flush({ scanId: 's', source: 'osv', ...counts, packages: { checked: 87, skipped: 1 } });
    await fixture.whenStable();
    const result = page.querySelector('.done')!.textContent!.replace(/\s+/g, ' ');
    expect(result).toContain('87 packages checked');
    expect(result).toContain('1 not checked, because the lockfile does not show it comes from');
  });
});
