package ghidrassist.automation;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Pure Java deterministic GA-18 bounded executor regression. */
public final class AutomationRpcExecutorSelfTest {
    private static int assertions;

    public static void main(String[] args) throws Exception {
        boundedWorkersQueueAndBackpressure();
        System.out.println("AUTOMATION RPC EXECUTOR PASS: assertions="+assertions);
    }

    private static void boundedWorkersQueueAndBackpressure() throws Exception {
        var executor=AutomationRpcExecutor.create();
        check(executor.getCorePoolSize()==AutomationRpcExecutor.MAX_THREADS,
            "core worker bound");
        check(executor.getMaximumPoolSize()==AutomationRpcExecutor.MAX_THREADS,
            "maximum worker bound");
        check(executor.getQueue().remainingCapacity()==
            AutomationRpcExecutor.QUEUE_CAPACITY,"queue bound");
        check(executor.allowsCoreThreadTimeOut(),"idle workers may retire");

        CountDownLatch release=new CountDownLatch(1);
        CountDownLatch workersStarted=
            new CountDownLatch(AutomationRpcExecutor.MAX_THREADS);
        Runnable blocked=()->{
            workersStarted.countDown();
            try {
                release.await();
            } catch(InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        };
        for(int i=0;i<AutomationRpcExecutor.MAX_THREADS;i++)
            executor.execute(blocked);
        check(workersStarted.await(5,TimeUnit.SECONDS),
            "all bounded workers started");

        for(int i=0;i<AutomationRpcExecutor.QUEUE_CAPACITY;i++)
            executor.execute(blocked);
        check(executor.getQueue().size()==AutomationRpcExecutor.QUEUE_CAPACITY,
            "bounded queue saturated");
        check(executor.getPoolSize()<=AutomationRpcExecutor.MAX_THREADS,
            "worker count never exceeds bound");

        String caller=Thread.currentThread().getName();
        AtomicReference<String> overflowThread=new AtomicReference<>();
        executor.execute(()->overflowThread.set(Thread.currentThread().getName()));
        check(caller.equals(overflowThread.get()),
            "overflow executes in caller as deterministic backpressure");

        release.countDown();
        executor.shutdown();
        check(executor.awaitTermination(5,TimeUnit.SECONDS),
            "executor terminates after release");
        check(executor.isShutdown(),"shutdown state retained");
    }

    private static void check(boolean condition,String label) {
        assertions++;
        if(!condition)throw new AssertionError(label);
    }
}
