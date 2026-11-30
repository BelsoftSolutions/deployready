export function run(userCode: string) {
  return new Function(userCode)();
}
