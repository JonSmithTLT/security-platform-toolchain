// Text on a page in React.
import { h, Fragment, say, value } from "../run/say.mjs";

const count = Number(value.length);
const late = count > 1;

function Page() {
  return (
    <main role="alert">
      <h1>Parcel Portal is down</h1>
      <p>
        This text goes on
        over two lines.
      </p>
      <p>Hello {value}!</p>
      <p>Open{" "}the {"depot"}</p>
      <p>{value}</p>
      <p>Click <b>here</b> now</p>
      <p>Salt &amp; pepper, caf&#233; &lt;b&gt;</p>
      <img alt="A parcel &amp; a van" title={"In braces"} aria-label={`Parcel ${value}`} />
      <p>{late ? "late" : 'on time'}</p>
      {/* A "comment" */}
      {[value].map((n) => <li key={n}>Row {n}</li>)}
      <>In a fragment, it's "quoted" // no comment</>
      <input placeholder='Write "here"' disabled />
    </main>
  );
}

say("outside the page");
Page();
