import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { SessionService } from '../../services/session.service';
import { ImportScanPage } from './import-scan';

describe('ImportScanPage', () => {
  async function dropReport(report: object): Promise<HTMLSelectElement> {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: SessionService, useValue: { can: () => true, signedIn: () => false } },
      ],
    });
    const fixture = TestBed.createComponent(ImportScanPage);
    await fixture.whenStable();
    const page: HTMLElement = fixture.nativeElement;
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
});
