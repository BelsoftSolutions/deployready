export const Message = ({ html }: { html: string }) => <div dangerouslySetInnerHTML={{ __html: html }} />;
