package ghidrassist.automation;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;

/**
 * Resolves the active CodeBrowser function without ever reinterpreting a
 * Listing location from another Program as an address in the current Program.
 */
public final class AutomationFunctionLocation {
    private AutomationFunctionLocation() {}

    public static Function require(Program activeProgram, ProgramLocation location,
            String scope) {
        if(activeProgram==null)
            throw new IllegalStateException("No active program");
        if(location==null || location.getAddress()==null)
            throw new IllegalStateException("No active function");
        if(location.getProgram()!=activeProgram)
            throw new IllegalStateException(
                "Stale "+scope+" location belongs to another program");
        Function function=activeProgram.getFunctionManager()
            .getFunctionContaining(location.getAddress());
        if(function==null)
            throw new IllegalStateException("No active function");
        return function;
    }
}
