import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}
import scala.collection.mutable

def methodJson(method: Method): ujson.Obj = ujson.Obj(
  "name" -> method.name,
  "full_name" -> method.fullName,
  "signature" -> method.signature,
  "file" -> method.filename,
  "line" -> method.lineNumber.map(n => ujson.Num(n)).getOrElse(ujson.Null),
  "column" -> method.columnNumber.map(n => ujson.Num(n)).getOrElse(ujson.Null)
)

@main def exportCalls(): Unit = {
  val config = ujson.read(Files.readString(Paths.get("query.json"), UTF_8))
  val entry = config("entry").str
  val maxDepth = config("depth").num.toInt
  val graph = importCpg("cpg.bin", enhance = false).getOrElse(sys.error("Cannot load Joern CPG"))
  val methods = graph.method.isExternal(false).l.filterNot(_.name == "<global>")
  val matches = methods.filter { method =>
    method.name == entry || method.fullName == entry ||
      s"${method.filename.replace('\\', '/')}::${method.fullName}" == entry ||
      s"${method.filename.replace('\\', '/')}:${method.lineNumber.getOrElse(0)}::${method.fullName}" == entry
  }
  val output = if (matches.size != 1) {
    ujson.Obj("candidates" -> ujson.Arr.from(matches.map(methodJson)))
  } else {
    val root = matches.head
    val pending = mutable.Queue((root, 0))
    val seen = mutable.HashSet(root.id)
    val edges = mutable.ArrayBuffer.empty[ujson.Value]
    while (pending.nonEmpty) {
      val (caller, depth) = pending.dequeue()
      if (depth < maxDepth) {
        caller.callOut.foreach { call =>
          val candidates = call.callee.isExternal(false).l.distinct
          val target = if (candidates.size == 1) candidates.headOption else None
          if (!call.name.startsWith("<operator>.") || target.nonEmpty) {
            target.foreach { callee =>
              if (seen.add(callee.id)) pending.enqueue((callee, depth + 1))
            }
            edges += ujson.Obj(
              "caller" -> methodJson(caller),
              "callee" -> target.map(methodJson).getOrElse(ujson.Null),
              "target_name" -> call.name,
              "target_full_name" -> call.methodFullName,
              "file" -> caller.filename,
              "line" -> call.lineNumber.map(n => ujson.Num(n)).getOrElse(ujson.Null),
              "column" -> call.columnNumber.map(n => ujson.Num(n)).getOrElse(ujson.Null),
              "code" -> call.code,
              "dispatch" -> call.dispatchType,
              "candidates" -> ujson.Arr.from(candidates.map(methodJson))
            )
          }
        }
      }
    }
    ujson.Obj("entry" -> methodJson(root), "edges" -> ujson.Arr.from(edges))
  }
  Files.writeString(Paths.get("raw.json"), ujson.write(output), UTF_8)
}
