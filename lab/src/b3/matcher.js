// Bài 20 – NoSQL injection: bộ so khớp kiểu MongoDB tí hon ($ne $gt $gte $lt $lte $in $nin $regex $exists $or $and).
function cmp(val, cond) {
  if (cond === null || typeof cond !== "object" || Array.isArray(cond)) return val === cond;
  return Object.entries(cond).every(([op, arg]) => {
    switch (op) {
      case "$eq": return val === arg;
      case "$ne": return val !== arg;
      case "$gt": return val > arg;
      case "$gte": return val >= arg;
      case "$lt": return val < arg;
      case "$lte": return val <= arg;
      case "$in": return Array.isArray(arg) && arg.includes(val);
      case "$nin": return Array.isArray(arg) && !arg.includes(val);
      case "$exists": return (val !== undefined && val !== null) === !!arg;
      case "$regex": try { return new RegExp(String(arg).slice(0, 100)).test(String(val ?? "")); } catch { return false; }
      default: throw Object.assign(new Error(`Toán tử không hỗ trợ: ${op}`), { status: 400 });
    }
  });
}
export function matches(doc, filter) {
  return Object.entries(filter || {}).every(([k, cond]) => {
    if (k === "$or") return Array.isArray(cond) && cond.some((f) => matches(doc, f));
    if (k === "$and") return Array.isArray(cond) && cond.every((f) => matches(doc, f));
    return cmp(doc[k], cond);
  });
}
