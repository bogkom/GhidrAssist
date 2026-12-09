package ghidrassist.automation;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Bounded executor for the process-local authenticated Automation HTTP server.
 *
 * <p>The queue and worker count are deliberately finite. When both are full,
 * CallerRunsPolicy applies backpressure to the JDK HttpServer dispatcher
 * instead of allocating more worker threads or accepting an unbounded queue.</p>
 */
public final class AutomationRpcExecutor {
    public static final int MAX_THREADS=4;
    public static final int QUEUE_CAPACITY=32;
    public static final long IDLE_SECONDS=30;

    private AutomationRpcExecutor() {}

    public static ThreadPoolExecutor create() {
        AtomicInteger sequence=new AtomicInteger();
        ThreadPoolExecutor executor=new ThreadPoolExecutor(
            MAX_THREADS,MAX_THREADS,IDLE_SECONDS,TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(QUEUE_CAPACITY),
            runnable->{
                Thread thread=new Thread(runnable,
                    "GhidrAssist-automation-rpc-"+sequence.incrementAndGet());
                thread.setDaemon(true);
                return thread;
            },
            new ThreadPoolExecutor.CallerRunsPolicy());
        executor.allowCoreThreadTimeOut(true);
        return executor;
    }
}
