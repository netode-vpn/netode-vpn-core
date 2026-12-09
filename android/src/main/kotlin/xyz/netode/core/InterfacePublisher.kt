package xyz.netode.core

/** Preserve Android network identity when the native monitor only compares name/index. */
internal class InterfacePublisher {
    private data class Identity(val network: Long,val name: String,val index: Int)
    private var previous: Identity?=null

    @Synchronized
    fun publish(network: Long?,name: String,index: Int,expensive: Boolean,constrained: Boolean,
        update: (String,Int,Boolean,Boolean)->Unit) {
        val next=network?.let {Identity(it,name,index)}
        val old=previous
        if(old!=null&&next!=null&&old.network!=next.network&&old.name==next.name&&old.index==next.index) {
            // A queued loss notification may already see the replacement Network.
            // Make the native name/index monitor invalidate its old connections.
            update("",-1,false,false)
        }
        update(name,index,expensive,constrained)
        previous=next
    }
}
