import { boardMoves, BOARD_COLUMNS } from './board';

describe('board moves', () => {
  it('only offers moves the workflow allows and that have a column', () => {
    expect(boardMoves('new')).toEqual(['triaged']);
    expect(boardMoves('triaged')).toEqual(['in_progress']);
    expect(boardMoves('in_progress')).toEqual(['fixed', 'triaged']);
  });

  it('never offers accepting a risk from the board, because that needs a note', () => {
    for (const column of BOARD_COLUMNS) {
      expect(boardMoves(column)).not.toContain('accepted_risk');
    }
  });
});
