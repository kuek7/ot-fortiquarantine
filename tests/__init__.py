import logging

# Keep expected warnings from the code under test out of the test output.
logging.getLogger().addHandler(logging.NullHandler())
