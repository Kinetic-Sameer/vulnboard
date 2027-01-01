const MAX_BYTES = 5 * 1024 * 1024;

export interface JsonFile {
  name: string;
  size: number;
  content: unknown;
}

/** Reads a JSON file in the browser. Throws an error with a message for the user. */
export async function readJsonFile(file: File): Promise<JsonFile> {
  if (file.size > MAX_BYTES) throw new Error('That file is larger than 5 MB.');
  try {
    return { name: file.name, size: file.size, content: JSON.parse(await file.text()) };
  } catch {
    throw new Error(
      `${file.name} is not valid JSON. Export the report in JSON format and try again.`,
    );
  }
}
