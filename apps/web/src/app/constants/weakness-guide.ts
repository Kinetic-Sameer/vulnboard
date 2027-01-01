export interface WeaknessGuide {
  cwe: string;
  name: string;
  advice: string;
}

/** What to do about each kind of weakness, by number. Covers every CWE in the sample reports. */
export const WEAKNESS_GUIDES: readonly WeaknessGuide[] = [
  {
    cwe: 'CWE-20',
    name: 'Improper input validation',
    advice:
      'Describe the input you accept with a schema, such as zod, and check it where it enters the server. Refuse anything else, including text that is too long and numbers out of range.',
  },
  {
    cwe: 'CWE-22',
    name: 'Path traversal',
    advice:
      'Resolve the requested path and check that it is still inside the allowed folder. Better still, take an id from the user and look up the file name yourself.',
  },
  {
    cwe: 'CWE-74',
    name: 'Injection',
    advice:
      'Keep data apart from commands. Use an API that takes values separately, such as bound SQL parameters or a list of arguments, and escape for the exact place where the output is used.',
  },
  {
    cwe: 'CWE-77',
    name: 'Command injection',
    advice:
      'Do not build commands from strings. Call the program with a list of arguments and no shell, and only accept values from a fixed list.',
  },
  {
    cwe: 'CWE-79',
    name: 'Cross-site scripting (XSS)',
    advice:
      "Let your framework's templates escape output. Never pass user input to innerHTML, or to Angular's bypassSecurityTrust methods, without sanitising it. A strict Content Security Policy limits the damage if something slips through.",
  },
  {
    cwe: 'CWE-89',
    name: 'SQL injection',
    advice:
      'Send every value as a bound parameter ($1, $2). Never build SQL by joining strings. Pick table and column names from a fixed list.',
  },
  {
    cwe: 'CWE-94',
    name: 'Code injection',
    advice:
      'Never run user input as code. Avoid eval, new Function and templates that the user can write. If people need to enter formulas, use a small parser that only allows what you expect.',
  },
  {
    cwe: 'CWE-200',
    name: 'Exposure of sensitive information',
    advice:
      'Return only the fields the client needs, chosen by name. Keep stack traces, internal errors and personal data out of responses and logs.',
  },
  {
    cwe: 'CWE-248',
    name: 'Uncaught exception',
    advice:
      'Handle errors on every stream, promise and callback that touches outside input, so that one bad request cannot stop the process. Restart automatically as a safety net, not as the fix.',
  },
  {
    cwe: 'CWE-285',
    name: 'Improper authorisation',
    advice:
      'Check on the server, for every request, that this user may do this to this record. Put the check next to the data, not only in routing or middleware that a request can get around.',
  },
  {
    cwe: 'CWE-287',
    name: 'Improper authentication',
    advice:
      'Use a proven identity provider or library, with a second factor, and not your own session logic. When checking signed tokens, fix the algorithm and the key yourself. Never trust the ones the token names.',
  },
  {
    cwe: 'CWE-319',
    name: 'Sensitive data sent without encryption',
    advice:
      'Use HTTPS everywhere, including between your own services. Redirect plain HTTP and send the Strict-Transport-Security header.',
  },
  {
    cwe: 'CWE-327',
    name: 'Broken or risky cryptography',
    advice:
      'Use a current algorithm from a well-known library: argon2id for passwords, AES-GCM for encryption, and at least 2048 bits for RSA keys. Refuse the old ones, even when a client asks for them.',
  },
  {
    cwe: 'CWE-352',
    name: 'Cross-site request forgery (CSRF)',
    advice:
      'Set SameSite on session cookies, and check the Origin header or an anti-CSRF token on every request that changes something. Never change anything on a GET.',
  },
  {
    cwe: 'CWE-405',
    name: 'Small request, large amount of work',
    advice:
      'Limit what one request can cost: its size after decompression, its depth, the number of items and the time it may take. Add a rate limit for each client.',
  },
  {
    cwe: 'CWE-416',
    name: 'Use after free',
    advice:
      'This is a memory error in native code, so the fix is almost always an update of the library or base image. In your own C or C++, give memory one clear owner and test with AddressSanitizer.',
  },
  {
    cwe: 'CWE-476',
    name: 'Null pointer dereference',
    advice:
      'Check that a value is there before using it, above all when it comes from a parser or a failed call. In a library, update to the fixed version. Until then, expect a crash and make sure the service restarts.',
  },
  {
    cwe: 'CWE-497',
    name: 'Exposure of system information',
    advice:
      'Remove version numbers and server names from response headers and error pages. It does not fix a weakness, but it stops you from announcing which ones you may have.',
  },
  {
    cwe: 'CWE-611',
    name: 'XML external entities (XXE)',
    advice:
      'Turn off document type definitions and external entities in the XML parser, or use JSON for input you do not trust.',
  },
  {
    cwe: 'CWE-614',
    name: 'Session cookie without the Secure attribute',
    advice:
      'Set Secure on every session cookie so that it never travels over plain HTTP. Add HttpOnly and SameSite at the same time.',
  },
  {
    cwe: 'CWE-693',
    name: 'Protection mechanism failure',
    advice:
      'A safeguard is missing or can be got around. For a web page this is usually a response header. Add a Content-Security-Policy first, then X-Content-Type-Options: nosniff.',
  },
  {
    cwe: 'CWE-770',
    name: 'No limit on resources',
    advice:
      'Set a maximum for everything a client can make you store or process: body size, array length, page size, open connections and requests per minute.',
  },
  {
    cwe: 'CWE-787',
    name: 'Out-of-bounds write',
    advice:
      'This is a memory error in native code, and can let an attacker run their own. Update the library or base image soon. In your own C or C++, check every length before writing.',
  },
  {
    cwe: 'CWE-798',
    name: 'Hard-coded credentials',
    advice:
      'Move the secret to the environment or a secrets manager, then replace it with a new one. Deleting it from the code is not enough, because it is still in the git history.',
  },
  {
    cwe: 'CWE-843',
    name: 'Type confusion',
    advice:
      'Check the type of outside data before using it, as well as its value. In a native library, update to the fixed version.',
  },
  {
    cwe: 'CWE-862',
    name: 'Missing authorisation',
    advice:
      'Check permissions on the server for every request, and refuse by default. Hiding a button is not access control.',
  },
  {
    cwe: 'CWE-918',
    name: 'Server-side request forgery (SSRF)',
    advice:
      'Keep a list of the hosts your server may call, and refuse everything else. Do not follow redirects, and block private addresses. Validate the Host header before using it to build a URL.',
  },
  {
    cwe: 'CWE-1021',
    name: 'Clickjacking',
    advice:
      "Stop other sites from showing your pages in a frame: send Content-Security-Policy: frame-ancestors 'none', or list the sites that may.",
  },
  {
    cwe: 'CWE-1259',
    name: 'Improper handling of security tokens',
    advice:
      'Decide on the server which key and algorithm each kind of token uses, and check both every time. Never let the token, or the caller, choose how it is verified.',
  },
  {
    cwe: 'CWE-1321',
    name: 'Prototype pollution',
    advice:
      'Never deep-merge objects you do not trust. Refuse the keys __proto__, constructor and prototype, or use a Map or Object.create(null).',
  },
  {
    cwe: 'CWE-1333',
    name: 'Slow regular expression (ReDoS)',
    advice:
      'Limit the length of the text before matching it. Rewrite patterns with repeats inside repeats, such as (a+)+, or use an engine that always runs in linear time, such as RE2.',
  },
];
