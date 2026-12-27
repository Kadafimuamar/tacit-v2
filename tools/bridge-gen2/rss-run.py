import resource, subprocess, sys, time
t = time.time()
r = subprocess.run(sys.argv[1:])
u = resource.getrusage(resource.RUSAGE_CHILDREN)
sys.stderr.write("RSS_MAX_KB %d\nWALL_S %.1f\nCPU_USER_S %.1f\n" % (u.ru_maxrss, time.time() - t, u.ru_utime))
sys.exit(r.returncode)
