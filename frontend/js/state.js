// Navigation state only; connection and token data stay in their owning modules.
export const state = {
  workspace: 'playground',
  flow: 'authcode',
  flowByWorkspace: {playground: 'authcode', exchanges: 'idjag'},
};
