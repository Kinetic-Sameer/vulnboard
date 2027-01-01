# Code style

The aim is code that reads top to bottom, in plain words. `npm run lint` checks
what a tool can check, and CI runs it on every pull request.

## Where things go

In `apps/web/src/app`:

| Folder | What belongs there |
| --- | --- |
| `features` | One folder per page. Code that only one page uses stays with it. |
| `components` | Components that more than one page can use |
| `directives` | Behaviour added to an element, such as `vbFileDrop` |
| `pipes` | Formatting for templates. The pipe is a thin wrapper round a function in `utils`. |
| `services` | State and API calls shared across pages |
| `guards`, `interceptors` | Checks on navigation and on HTTP calls |
| `utils` | Plain functions with no Angular in them |
| `constants` | Fixed values, such as labels |

In `apps/api/src`:

| Folder | What belongs there |
| --- | --- |
| `routes` | One file per resource. Checks the input, calls a service, sends the answer. |
| `middleware` | Session, origin check, rate limits and the error handler |
| `services` | The rules and the SQL |
| `importers`, `intel` | One file per scanner, and one per outside source |
| `auth`, `db` | Passwords and tokens; the pool, migrations and the seed |
| `utils` | Plain functions with no knowledge of VulnBoard |

`packages/contracts/src` has one file per topic. A rule that both the API and the
web app need, such as `hasRole` or `canTransition`, lives there once.

## Functions

- One job each, with a name that says what it does. A main function should read
  like a list of steps, with the details in the functions below it.
- Return early instead of nesting.
- Limits, checked by ESLint: 6 paths through a function (cyclomatic complexity),
  2 levels of nesting, 50 lines and 5 parameters.
- When a function goes over, split it and name the parts. Do not raise the limit
  or switch the rule off for a line.

## Names

- Whole words: `finding`, not `f`. This goes for templates and short callbacks too.
- Functions start with a verb, and booleans read as a statement: `hasNote`,
  `isConflict`.
- Comments say why. If one has to say what, look for a better name first.
