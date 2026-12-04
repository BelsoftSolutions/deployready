// model definitions kept as text for the scanner
const schema = `
model Invoice {
  id     Int    @id
  total  Int
  userId String
}
`;
export default schema;
