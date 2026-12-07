// Escape HTML-significant characters before embedding JSON in a script element.
export function serializeJsonLd(value) {
  return JSON.stringify(value)
    .replace(/&/g, '\\u0026')
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e');
}

export function truncateDescription(value, limit = 155) {
  if (value.length <= limit) return value;
  const boundary = value.lastIndexOf(' ', limit);
  return value.slice(0, boundary > 0 ? boundary : limit);
}
