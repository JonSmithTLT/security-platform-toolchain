import java.util.function.Consumer;

import ghidra.app.extension.datatype.finder.DecompilerDataTypeReferenceFinder;
import ghidra.app.services.DataTypeReference;
import ghidra.app.services.DataTypeReferenceFinder;
import ghidra.app.services.FieldMatcher;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Program;
import ghidra.util.classfinder.ExtensionPointProperties;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Ghidra's own search for the functions that use a type, with one result at a time.
 *
 * Ghidra hands over the results from several threads at once. The bridge collects them in a map that is not made for
 * that, so a function could be missing from its answer without a sign. This class has a higher priority than Ghidra's,
 * so the bridge takes it. Its name must end with DataTypeReferenceFinder, or Ghidra does not see it.
 */
@ExtensionPointProperties(priority = 1000)
public class SptDataTypeReferenceFinder implements DataTypeReferenceFinder {

	private final DataTypeReferenceFinder ghidra = new DecompilerDataTypeReferenceFinder();

	private interface Search {
		void run(Consumer<DataTypeReference> callback) throws CancelledException;
	}

	/** After a stopped search, a thread can still have a result. The caller already reads the others then. */
	private static class OneAtATime implements Consumer<DataTypeReference> {
		private final Consumer<DataTypeReference> callback;
		private boolean over;

		OneAtATime(Consumer<DataTypeReference> callback) {
			this.callback = callback;
		}

		@Override
		public synchronized void accept(DataTypeReference reference) {
			if (!over) {
				callback.accept(reference);
			}
		}

		synchronized void end() {
			over = true;
		}
	}

	private static void run(Consumer<DataTypeReference> callback, Search search) throws CancelledException {
		OneAtATime results = new OneAtATime(callback);
		try {
			search.run(results);
		}
		finally {
			results.end();
		}
	}

	@Override
	public void findReferences(Program program, DataType type, Consumer<DataTypeReference> callback, TaskMonitor monitor)
			throws CancelledException {
		run(callback, results -> ghidra.findReferences(program, type, results, monitor));
	}

	@Override
	public void findReferences(Program program, DataType type, String field, Consumer<DataTypeReference> callback,
			TaskMonitor monitor) throws CancelledException {
		run(callback, results -> ghidra.findReferences(program, type, field, results, monitor));
	}

	@Override
	public void findReferences(Program program, FieldMatcher field, Consumer<DataTypeReference> callback,
			TaskMonitor monitor) throws CancelledException {
		run(callback, results -> ghidra.findReferences(program, field, results, monitor));
	}
}
