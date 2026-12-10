// Clipboard API is unavailable in insecure contexts (plain http on a LAN IP), so every
// copy button routes through here and reports success instead of throwing.
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
