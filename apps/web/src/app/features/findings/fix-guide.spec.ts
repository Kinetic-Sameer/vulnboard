import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { FixGuide } from './fix-guide';

describe('FixGuide', () => {
  async function render(cwe: string | null, fixAvailable: string | null = null) {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const fixture = TestBed.createComponent(FixGuide);
    fixture.componentRef.setInput('finding', { cwe, fixAvailable });
    await fixture.whenStable();
    return fixture.nativeElement as HTMLElement;
  }

  it('shows the fix and the advice for the weakness', async () => {
    const panel = await render('CWE-89', 'pg@8.1.0');
    expect(panel.textContent).toContain('The scanner suggests pg@8.1.0.');
    expect(panel.textContent).toContain('bound parameter');
    expect(panel.querySelector('a')!.getAttribute('href')).toBe('/weaknesses#cwe-89');
  });

  it('points to MITRE when we have no advice', async () => {
    const panel = await render('CWE-1');
    expect(panel.textContent).toContain('no advice for CWE-1 yet');
    expect(panel.querySelector('a')!.href).toBe('https://cwe.mitre.org/data/definitions/1.html');
  });

  it('still helps when the scanner named no weakness', async () => {
    expect((await render(null)).textContent).toContain('did not say what kind of weakness');
  });
});
