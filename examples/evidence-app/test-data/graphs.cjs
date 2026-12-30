// Invented graphs. The same numbers give the same graph each time.
const FIELDS = ["len", "data", "next"];

/** Boxes in groups of 12, some with fields. One line in 100 goes back to its own box, and one in 25 is a loop back. */
function invented(count, lines, { groups = true, fields = true, alone = 20 } = {}) {
  let seed = count * 7 + lines;
  const random = (below) => {
    seed = (seed * 48271) % 2147483647;
    return seed % below;
  };
  const boxes = Array.from({ length: count }, (_, i) => ({
    id: `step_${i}`,
    ...(groups && { group: `part_${Math.floor(i / 12)}.c` }),
    ...(fields && i % 9 === 4 && { fields: FIELDS }),
  }));
  const linked = boxes.filter((_, i) => i % alone !== alone - 1);
  const drawn = Array.from({ length: lines }, (_, i) => {
    const from = random(linked.length);
    let to = random(10) < 7 ? Math.min(linked.length - 1, from + 1 + random(10)) : random(linked.length);
    if (i % 100 === 7) to = from;
    if (i % 25 === 3) to = Math.max(0, from - 1 - random(8));
    const target = linked[to];
    return {
      from: linked[from].id,
      to: target.id,
      ...(target.fields && random(10) < 6 && { field: FIELDS[random(3)] }),
    };
  });
  return { boxes, lines: drawn };
}

module.exports = {
  invented,
  graphs: {
    "groups, and lines that end at a field": invented(24, 40),
    "loops, and boxes that nothing links to": invented(30, 45, { groups: false, fields: false, alone: 6 }),
    "200 boxes and 400 lines": invented(200, 400),
  },
};
