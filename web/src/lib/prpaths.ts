export function shortSha(sha: string): string {
  return sha.length > 7 ? sha.slice(0, 7) : sha;
}

export function shortId(id: string): string {
  return id.length > 12 ? id.slice(0, 12) : id;
}

export function prDetailPath(owner: string, repo: string, number: number): string {
  return `/prs/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${number}`;
}
