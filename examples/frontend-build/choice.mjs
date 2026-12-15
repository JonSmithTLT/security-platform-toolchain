export const releases = { compass: "Compass 1.8", gauge: "Gauge 1.8" };

export function validate(id, record) {
  if (!record || record.id !== id || record.release !== releases[id] ||
      !Number.isInteger(record.build) || !Number.isInteger(record.revision) ||
      record.source !== `${id}/1.8/notes.md`) {
    throw new Error("Unexpected release details");
  }
  return record;
}
