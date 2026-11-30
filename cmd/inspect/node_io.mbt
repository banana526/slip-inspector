///|
extern "js" fn parse_limit(value : String) -> Int32 =
  #|value => /^[0-9]+$/.test(value) && Number(value) <= 2147483647 ? Number(value) : 0

///|
extern "js" fn argument_count() -> Int32 = "() => process.argv.length - 2"

///|
extern "js" fn argument(index : Int32) -> String = "index => process.argv[index + 2]"

///|
extern "js" fn hex(bytes : Bytes) -> String = "bytes => Buffer.from(bytes).toString('hex')"

///|
extern "js" fn stderr(text : String) -> Unit = "text => console.error(text)"

///|
extern "js" fn set_status(status : Int32) -> Unit = "status => { process.exitCode = status }"

///|
extern "js" fn read_capture(path : String, consume : (Bytes) -> Bool) -> String =
  #|(path, consume) => {
  #|  const fs = require('node:fs');
  #|  try {
  #|    const useStdin = path === '-';
  #|    const fd = useStdin ? 0 : fs.openSync(path, 'r');
  #|    try {
  #|      const buffer = new Uint8Array(4096);
  #|      let size;
  #|      while ((size = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
  #|        if (!consume(buffer.subarray(0, size))) break;
  #|      }
  #|    } finally {
  #|      if (!useStdin) fs.closeSync(fd);
  #|    }
  #|    return '';
  #|  } catch (error) {
  #|    return error.message || String(error);
  #|  }
  #|}
